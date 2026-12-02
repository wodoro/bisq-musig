use std::fmt::{Display, Formatter};
use std::future::{self, Future};
use std::marker::{Send, Sync};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bdk_wallet::bitcoin::hashes::Hash as _;
use bdk_wallet::bitcoin::{Amount, FeeRate, Network, Psbt, Transaction, Txid, Weight, consensus};
use bdk_wallet::chain::ChainPosition;
use bdk_wallet::serde_json;
use chain::observe::Submission;
use drop_stream::DropStreamExt as _;
use futures_util::stream::{self, BoxStream, Stream, StreamExt as _, TryStream, TryStreamExt as _};
use prost::Message;
use protocol::chain_watch::{Party, SpendClass, WatchedOutput};
use protocol::custom_payout;
use protocol::fees::{self, BumpInput, FeeRateRange};
use protocol::state::{ClosureType, TradeErrorState, TradeState};
use protocol::timelocks::TimelockParams;
use serde::Serialize;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout_at;
use tonic::{Request, Response, Result, Status};
use tracing::{Span, debug, error, instrument, trace, warn};
use wallet::cpfp::{self, CpfpError, CpfpFunding, CpfpRequest};
use wallet::error::WalletErrorKind;
use wallet::protocol_wallet_api::ProtocolWalletApi;

use crate::bmp_wallet_service::{BroadcastRejected, PaymentGate, status_from};
use crate::chain_driver::{ChainDriver, custom_payout_send_state, deposit_timeout, swap_due_tip};
use crate::chain_engine::{
    ChainEngine, OutboxEntry, STALE_ALERT, SendOutcome, Submitted, TradeChainStatus,
};
use crate::durable_trades::{DurableTrades, TradeCoins};
use crate::error::{self, DaemonError, Outcome, Reason};
use crate::fee_estimate::{FeeEstimate, FeeEstimator};
use crate::pb::convert::{CheckInSignedRange as _, SentNonceShares, TryProtoInto};
pub use crate::pb::musigrpc::musig_server::MusigServer;
use crate::pb::musigrpc::{
    AbortTradeSetupRequest, AbortTradeSetupResponse, BumpFeeRequest, BumpFeeResponse,
    CloseTradeRequest, CloseTradeResponse, CustomCloseTradeRequest, CustomCloseTradeResponse,
    CustomPayoutPreview, CustomPayoutPsbt, CustomPayoutPsbtRequest, CustomPayoutStatus,
    DepositPsbt, DepositTxSignatureRequest, FeeRateBounds, FeeRateNegotiation,
    GetTradeStatusRequest, NonceSharesMessage, NonceSharesRequest, PartialSignaturesMessage,
    PartialSignaturesRequest, PubKeySharesRequest, PubKeySharesResponse, PublishDepositTxRequest,
    PublishWarningTxRequest, PublishWarningTxResponse, SetFeeRateEstimateRequest,
    SetFeeRateEstimateResponse, SubscribeTradeChainStatusRequest,
    SubscribeTxConfirmationStatusRequest, SwapTxSignatureRequest, SwapTxSignatureResponse,
    TradeChainStatus as TradeChainStatusProto, TradeOutputSpend, TradeStatus, TxConfirmationStatus,
    TxKind, musig_server,
};
pub use crate::pb::walletrpc::wallet_server::WalletServer;
use crate::pb::walletrpc::{
    ConfEvent, ConfRequest, ListUnspentRequest, ListUnspentResponse, NewAddressRequest,
    NewAddressResponse, WalletBalanceRequest, WalletBalanceResponse, wallet_server,
};
use crate::protocol::{
    AgreedFeeRates, ExchangedKeys, FeeAgreement, OwnWarningTx, ProtocolErrorKind, Role, TradeModel,
    TradeModelMemoryStore, TradeModelStore as _,
};
use crate::replay::{Replay, StepRequest, StepStore};
pub use crate::setups::{SETUP_SWEEP_PERIOD, SETUP_TTL, WallClock};
use crate::setups::{SetupAbort, SetupStarts};
use crate::trade_store::StoreOutbox;
use crate::trade_wallet::{TradeWallet, WaitDeadline};
use crate::wallet::{TxConfidence, WalletService};

/// The `Musig` trade-protocol service. Its trades are funded from, signed by and paid out to
/// the trade wallet; without one (see [`Self::with_trade_wallet`]), or with one on a network
/// where [`trades_allowed_on`] is false, every trade fails with `FAILED_PRECONDITION`.
///
/// Every step runs on the blocking pool: it does wallet and signing work that must not
/// stall the async workers, and it runs to its end once started, also when its client cancels
/// or times out, so that a retry finds the step completed and replays it (ADR-0009 D4). A step
/// that waits for the wallet has not started: past [`WALLET_STEP_WAIT_LIMIT`] it is refused, with
/// nothing done. A new custom payout signature is also refused past [`CUSTOM_PAYOUT_SIGN_LIMIT`].
#[derive(Default)]
pub struct MusigImpl {
    trade_models: Arc<TradeModelMemoryStore>,
    trade_wallet: Option<Arc<dyn TradeWallet>>,
    steps: Arc<StepStore>,
    chain_engine: Option<Arc<ChainEngine>>,
    durable: Arc<DurableTrades>,
    /// The client's or the node's fee estimate (ADR-0003 D1): what a new trade's fee rate ranges
    /// are taken from, and a lower bound of a bump target.
    fee_estimator: Arc<FeeEstimator>,
    /// When each setup of this run started, for `SETUP_TTL` (ADR-0002 D2).
    setup_starts: Arc<SetupStarts>,
    wait_limit: WaitLimit,
}

impl MusigImpl {
    /// The daemon of `trade_wallet`, whose fee estimate is what the client pushes, or on regtest
    /// a fixed one (see [`FeeEstimator::without_node`]).
    pub fn with_trade_wallet(trade_wallet: Arc<dyn TradeWallet>) -> Self {
        Self {
            fee_estimator: Arc::new(FeeEstimator::without_node(trade_wallet.network())),
            trade_wallet: Some(trade_wallet),
            ..Self::default()
        }
    }

    /// Keeps the trades in the trade store in `dir` (ADR-0004), which opens once the trade
    /// wallet is open: until then every `Musig` call is `UNAVAILABLE`. `outbox` must be the one
    /// of the chain engine, if any, and this must be called before [`Self::with_chain_engine`].
    #[must_use]
    pub fn with_trade_store(mut self, dir: PathBuf, outbox: Arc<StoreOutbox>) -> Self {
        self.durable = Arc::new(DurableTrades::in_dir(dir, outbox));
        self
    }

    /// What a payment from the trade wallet waits for: the load of the trade store and the coin
    /// steps of a start, which every use of the wallet by the trades runs first. Call it after
    /// [`Self::with_trade_store`] and hand it to the wallet service; `None` without a trade wallet.
    pub fn payment_gate(&self) -> Option<Arc<dyn PaymentGate>> {
        let network = self.trade_wallet.as_ref()?.network();
        Some(Arc::new(TradeCoins {
            durable: Arc::clone(&self.durable),
            models: Arc::clone(&self.trade_models),
            network,
        }))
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
        self.durable.set_engine(Arc::clone(&engine));
        let driver = ChainDriver {
            engine: Arc::clone(&engine),
            trade_models: Arc::clone(&self.trade_models),
            trade_wallet: self.trade_wallet.clone(),
            durable: Arc::clone(&self.durable),
            fee_estimator: self.fee_estimator.clone(),
            memory: crate::chain_driver::DriverMemory::default(),
        };
        let task = tokio::spawn(driver.run(interval));
        self.chain_engine = Some(engine);
        (self, task)
    }

    /// Measures `SETUP_TTL` on `clock` instead of the system's wall clock, also in the task of
    /// [`Self::with_setup_expiry`] if it already started. For tests: musigd keeps the system
    /// clock. A setup started before the call keeps the start time its `InitTrade` read from the
    /// clock before, so set the clock before the first setup.
    #[must_use]
    pub fn with_wall_clock(self, clock: WallClock) -> Self {
        self.setup_starts.set_clock(clock);
        self
    }

    /// Starts the task that aborts each setup still uncommitted `SETUP_TTL` after its `InitTrade`
    /// and releases its coins (ADR-0002 D2, ADR-0004 D5), and retries the pending releases of
    /// aborted setups, every `period`. The task also loads the trade store and, at its first use
    /// of the wallet, runs the coin steps of the restart, so the coins of the setups that a
    /// restart aborted are released with no client call. Call it after
    /// [`Self::with_trade_store`] and inside a Tokio runtime; without a trade wallet no task
    /// starts. The task runs until the runtime ends, so its handle ends only if it panicked.
    pub fn with_setup_expiry(self, period: Duration) -> (Self, Option<JoinHandle<()>>) {
        let task = self
            .setup_abort()
            .ok()
            .map(|abort| tokio::spawn(abort.run_sweeps(period)));
        (self, task)
    }

    /// Takes the fee estimate from `estimator` (ADR-0003 D1), such as one that also asks the
    /// daemon's Bitcoin Core node, for the steps and for the chain driver: call it before
    /// [`Self::with_chain_engine`], which hands it on.
    #[must_use]
    pub fn with_fee_estimator(mut self, estimator: Arc<FeeEstimator>) -> Self {
        self.fee_estimator = estimator;
        self
    }

    /// Has the engine, if any, watch a trade that `SignDepositTx` did not track, from the
    /// engine's base height (see [`track_trade`]).
    async fn track_trade(&self, trade_id: &str) -> Result<()> {
        let Some(engine) = &self.chain_engine else {
            return Ok(());
        };
        let trade_model = self.trade_model(trade_id)?;
        track_trade(Arc::clone(engine), trade_model, trade_id.to_owned()).await
    }

    /// The tip of a trade's clocks (ADR-0002 D4, ADR-0005 D7): the engine's, `CHAIN_BACKEND_
    /// UNAVAILABLE` if the chain backend gives none, else the wallet's last synced tip, if any.
    async fn clock_tip(&self) -> Result<Option<u32>> {
        let Some(engine) = &self.chain_engine else {
            return Ok(self.trade_wallet.as_ref().and_then(|w| w.tip_height()));
        };
        let tip = engine.tip_height().await.map_err(|e| {
            // The backend's text can name the node's URL.
            error!(error = %e, "The chain backend gave no tip.");
            error::status(
                Reason::ChainBackendUnavailable,
                "the chain backend gives no tip",
            )
        })?;
        Ok(Some(tip))
    }

    /// [`Self::clock_tip`] if `needed` says the trade has a clock to start, read with no trade
    /// locked; `None` otherwise, so a retry of a step whose clock is set needs no chain backend.
    async fn clock_tip_if(
        &self,
        trade_id: &str,
        needed: impl FnOnce(&TradeModel) -> bool + Send + 'static,
    ) -> Result<Option<u32>> {
        Ok(match self.clock_tip_when(trade_id, needed).await? {
            TipRead::Read(tip) => tip,
            TipRead::Skipped => None,
        })
    }

    /// [`Self::clock_tip_if`], telling a tip that was not read, as `needed` said none was, from
    /// one read without a clock to read it from.
    async fn clock_tip_when(
        &self,
        trade_id: &str,
        needed: impl FnOnce(&TradeModel) -> bool + Send + 'static,
    ) -> Result<TipRead> {
        // An unknown trade fails in the step itself, with its own error.
        let Ok(model) = self.trade_model(trade_id) else {
            return self.clock_tip().await.map(TipRead::Read);
        };
        if run_blocking(move || Ok(needed(&*lock_trade_model(&model)?))).await? {
            self.clock_tip().await.map(TipRead::Read)
        } else {
            Ok(TipRead::Skipped)
        }
    }

    /// `DEPOSIT_TIMED_OUT` from the deadline at which the chain driver reclaims
    /// ([`TradeModel::reclaim_deadline`]) on (ADR-0005 D7), while the chain engine
    /// sees the Deposit Tx in no block: the chain driver then reclaims our deposit inputs, so
    /// this daemon no longer sends the Deposit Tx. Without an engine nothing reclaims them, and
    /// before its first sync after a start the engine has no view to refuse on.
    async fn refuse_if_deposit_timed_out(&self, trade_id: &str) -> Result<()> {
        let Some(engine) = &self.chain_engine else {
            return Ok(());
        };
        let in_no_block = engine
            .subscribe(trade_id)
            .borrow()
            .as_ref()
            .is_some_and(|s| s.deposit.confirmations == 0);
        if !in_no_block {
            return Ok(());
        }
        let model = self.trade_model(trade_id)?;
        let deadline =
            run_blocking(move || Ok(lock_trade_model(&model)?.reclaim_deadline())).await?;
        match (deadline, self.clock_tip().await?) {
            (Some(deadline), Some(tip)) if tip >= deadline => Err(error::status(
                Reason::DepositTimedOut,
                format!("the deposit timed out at tip {deadline}; its inputs are reclaimed"),
            )),
            _ => Ok(()),
        }
    }

    async fn track_trade_from(&self, trade_id: &str, tip: u32) -> Result<()> {
        let Some(engine) = &self.chain_engine else {
            return Ok(());
        };
        let (engine, trade_model) = (Arc::clone(engine), self.trade_model(trade_id)?);
        let trade_id = trade_id.to_owned();
        run_blocking(move || {
            let tracked = lock_trade_model(&trade_model)?.tracked_trade(engine.watch_start(tip))?;
            engine.track(&trade_id, tracked);
            Ok(())
        })
        .await
    }

    /// Broadcasts a signed closing tx in a task of the runtime, not of the request, so that a
    /// cancelled call cannot stop it half way (see [`broadcast_trade_tx`]). The trade is closed
    /// already, so the retry contract of `CloseTrade` and `CustomCloseTrade` is this: with a
    /// chain engine the tx stays queued and is resubmitted at every block until it is final;
    /// without one (ADR-0005 D8) it goes out once per call, and a client that got an error with
    /// an unknown outcome must call again, or nothing sends it.
    async fn broadcast_closing_tx(&self, trade_id: String, tx: Transaction) -> Result<Txid> {
        let trade_wallet = Arc::clone(self.trade_wallet()?);
        let engine = self.chain_engine.clone();
        tokio::spawn(async move {
            broadcast_trade_tx(&*trade_wallet, engine.as_deref(), &trade_id, &tx, false).await
        })
        .await
        .map_err(|e| ended_abnormally(&e))?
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
            package_fee: None,
        };
        if engine.is_queued(entry.txid()) {
            return Ok(());
        }
        engine
            .enqueue(&entry)
            .map_err(|e| outbox_failure(trade_id, &e))
    }

    /// The node's relay floor, if there is a chain engine and it knows one.
    async fn relay_floor(&self) -> Option<FeeRate> {
        match &self.chain_engine {
            Some(engine) => engine.relay_floor().await,
            None => None,
        }
    }

    fn trade_wallet(&self) -> Result<&Arc<dyn TradeWallet>> {
        let trade_wallet = self.trade_wallet.as_ref().ok_or_else(|| {
            error::status(
                Reason::TradeWalletNotConfigured,
                "no trade wallet configured; start musigd with --wallet-dir",
            )
        })?;
        let network = trade_wallet.network();
        if !trades_allowed_on(network) {
            return Err(error::status(
                Reason::TradesDisabledOnNetwork,
                format!(
                    "MuSig trades are disabled on {network}: the daemon is not ready for real \
                     funds yet"
                ),
            ));
        }
        Ok(trade_wallet)
    }

    fn trade_model(&self, trade_id: &str) -> Result<Arc<Mutex<TradeModel>>> {
        self.trade_models.get_trade_model(trade_id).ok_or_else(|| {
            self.durable
                .unavailable(trade_id)
                .unwrap_or_else(|| trade_not_found(trade_id))
        })
    }

    /// The abort of this daemon's setups, which needs the trade wallet.
    pub(crate) fn setup_abort(&self) -> Result<SetupAbort> {
        Ok(SetupAbort {
            models: Arc::clone(&self.trade_models),
            durable: Arc::clone(&self.durable),
            steps: Arc::clone(&self.steps),
            starts: Arc::clone(&self.setup_starts),
            wallet: Arc::clone(self.trade_wallet()?),
            wait_limit: self.wait_limit,
        })
    }

    /// Loads the trade store and its trades, once the trade wallet is open. It waits for no
    /// wallet, only for a load by another caller, for [`WALLET_STEP_WAIT_LIMIT`] at most.
    async fn trades_ready(&self) -> Result<()> {
        self.trades_ready_by(self.wait_limit.after(Instant::now()))
            .await
    }

    /// As [`Self::trades_ready`], for a call that waits for the wallet itself, until `deadline`.
    async fn trades_ready_by(&self, deadline: WaitDeadline) -> Result<()> {
        let Some(trade_wallet) = &self.trade_wallet else {
            return Ok(());
        };
        let load = self.durable.load(&self.trade_models, &**trade_wallet);
        timeout_at(deadline.at(), load)
            .await
            .map_err(|_| error::status(Reason::DaemonNotReady, "the trade store is not ready"))?
    }

    /// Runs the step of `request` once (see [`StepStore::run`]), with its trade locked. The step
    /// ends by the commit rule of [`DurableTrades::finish`] inside the run, so that only a step
    /// whose trade record is committed is stored for replay; a failed one, its trade reloaded
    /// from the committed record, is not.
    async fn handle_musig_request<Req, Res, F>(
        &self,
        request: Request<Req>,
        handler: F,
    ) -> Result<Response<Res>>
    where
        Req: MusigRequest + StepRequest + Send + 'static,
        Res: Serialize + Message + Default + Send + 'static,
        F: FnOnce(Req, &mut TradeModel) -> Result<Res> + Send + 'static,
    {
        handle_request_async(request, |request| async move {
            self.trades_ready().await?;
            let trade_model = self.trade_model(request.trade_id())?;
            let (steps, durable) = (Arc::clone(&self.steps), Arc::clone(&self.durable));
            run_blocking(move || {
                let mut trade_model = lock_trade_model(&trade_model)?;
                let trade_id = request.trade_id().to_owned();
                refuse_if_aborted(&durable, &trade_id)?;
                steps.run(&trade_id, request.step(), || {
                    let outcome = refuse_if_degraded(&durable, &trade_id)
                        .and_then(|()| handler(request, &mut trade_model));
                    durable.finish(&mut trade_model, outcome)
                })
            })
            .await
        })
        .await
    }

    /// As [`Self::handle_musig_request`], for handlers that use the trade wallet.
    ///
    /// Lock order, which every handler keeps: the async wallet lock, then the trade model's
    /// mutex, then the short [`StepStore`] mutex, which is never held across a handler. The
    /// wallet stays locked for the whole handler. A completed step is answered before the wallet
    /// is waited for, as it needs none and a sync may hold the wallet for long. The wait ends at
    /// `deadline`, before anything of the step is done; the wait for the trade has no bound.
    async fn handle_musig_wallet_request<Req, Res, F>(
        &self,
        request: Request<Req>,
        deadline: WaitDeadline,
        handler: F,
    ) -> Result<Response<Res>>
    where
        Req: MusigRequest + StepRequest + Send + 'static,
        Res: Serialize + Message + Default + Send + 'static,
        F: FnOnce(Req, &mut TradeModel, &mut dyn ProtocolWalletApi) -> Result<Res> + Send + 'static,
    {
        self.handle_musig_wallet_request_unless_exempt(request, deadline, |_, _| false, handler)
            .await
    }

    /// A wallet step of a client, `GetNonceShares` run by `handler` within the calls' wait limit,
    /// for tests that check what a step finds in the wallet.
    #[cfg(test)]
    pub(crate) async fn wallet_step<F>(
        &self,
        request: NonceSharesRequest,
        handler: F,
    ) -> Result<Response<NonceSharesMessage>>
    where
        F: FnOnce(
                NonceSharesRequest,
                &mut TradeModel,
                &mut dyn ProtocolWalletApi,
            ) -> Result<NonceSharesMessage>
            + Send
            + 'static,
    {
        let deadline = self.wait_limit.after(Instant::now());
        self.handle_musig_wallet_request(Request::new(request), deadline, handler)
            .await
    }

    /// As [`Self::handle_musig_wallet_request`], with the steps that `exempt` names served for a
    /// degraded trade as well (see [`refuse_if_degraded`]).
    async fn handle_musig_wallet_request_unless_exempt<Req, Res, F>(
        &self,
        request: Request<Req>,
        deadline: WaitDeadline,
        exempt: fn(&Req, &TradeModel) -> bool,
        handler: F,
    ) -> Result<Response<Res>>
    where
        Req: MusigRequest + StepRequest + Send + 'static,
        Res: Serialize + Message + Default + Send + 'static,
        F: FnOnce(Req, &mut TradeModel, &mut dyn ProtocolWalletApi) -> Result<Res> + Send + 'static,
    {
        handle_request_async(request, |request| async move {
            let trade_wallet = Arc::clone(self.trade_wallet()?);
            self.trades_ready_by(deadline).await?;
            // Looked up first, so that a request for an unknown trade fails without waiting
            // for the wallet, which a sync may hold for long.
            let trade_model = self.trade_model(request.trade_id())?;
            let (steps, durable) = (Arc::clone(&self.steps), Arc::clone(&self.durable));
            let models = Arc::clone(&self.trade_models);
            run_blocking(move || {
                let trade_id = request.trade_id().to_owned();
                refuse_if_quarantined(&trade_model)?;
                if let Some(response) = steps.replayed(&trade_id, request.step())? {
                    return Ok(response);
                }
                let mut wallet =
                    durable.lock_reconciled(&models, &*trade_wallet, deadline, Some(&trade_id))?;
                let mut trade_model = lock_trade_model(&trade_model)?;
                refuse_if_aborted(&durable, &trade_id)?;
                steps.run(&trade_id, request.step(), || {
                    let gate = if exempt(&request, &trade_model) {
                        Ok(())
                    } else {
                        refuse_if_degraded(&durable, &trade_id)
                    };
                    let outcome =
                        gate.and_then(|()| handler(request, &mut trade_model, &mut *wallet));
                    durable.finish(&mut trade_model, outcome)
                })
            })
            .await
        })
        .await
    }

    /// `SignCustomPayoutTx` of a call that came at `arrived`: it makes a new signature only within
    /// [`CUSTOM_PAYOUT_SIGN_LIMIT`] of that, and answers a replay, which signs nothing, at any age.
    async fn sign_custom_payout_tx_arrived(
        &self,
        request: Request<CustomPayoutPsbtRequest>,
        arrived: Instant,
    ) -> Result<Response<CustomPayoutPsbt>> {
        let deadline = self.wait_limit.after(arrived);
        let engine = self.chain_engine.clone();
        // Read before the wallet and the trade are locked, as for `PublishWarningTx`.
        let relay_floor = self.relay_floor().await;
        self.handle_musig_wallet_request(request, deadline, move |request, trade_model, wallet| {
            let (seller_amount, fee_rate) = custom_payout_values(&request)?;
            // The stored PSBT, after a restart too, as the step store keeps responses in memory.
            // A replay is never refused for a floor that rose since: it signs nothing.
            let psbt =
                if let Some(psbt) = trade_model.custom_payout_replay(seller_amount, fee_rate)? {
                    psbt
                } else {
                    if let Some(engine) = &engine {
                        let status = engine.subscribe(&request.trade_id).borrow().clone();
                        let queued = engine.queued_for(&request.trade_id);
                        let timed_out = deposit_timeout(trade_model, status.as_ref(), &queued);
                        check_custom_payout_inputs(status.as_ref(), timed_out)?;
                        // Without a floor nothing tells that the node takes the payout, as for
                        // `PublishWarningTx`; a daemon without an engine has none to ask.
                        let floor = relay_floor.ok_or_else(|| {
                            error::status(
                                Reason::ChainBackendUnavailable,
                                "the node gave no relay floor for the Custom Payout Tx",
                            )
                        })?;
                        let (_, fee, weight) =
                            trade_model.preview_custom_payout(seller_amount, fee_rate)?;
                        check_custom_payout_relay_floor(fee, weight, floor)?;
                    }
                    check_custom_payout_in_time(&request.trade_id, arrived)?;
                    trade_model.sign_custom_payout(seller_amount, fee_rate, wallet)?
                };
            let txid = psbt.unsigned_tx.compute_txid();
            if let Some(engine) = &engine {
                // The engine knows the payout by its txid from its first signature on, so that
                // the peer's finalization is classified at once.
                engine.set_custom_payout(&request.trade_id, txid);
            }
            Ok(CustomPayoutPsbt {
                psbt: psbt.serialize(),
                tx_id: txid.to_string(),
                buyers_payout_amount_including_fee: output_sats(&psbt.unsigned_tx, 0),
                sellers_payout_amount_including_fee: output_sats(&psbt.unsigned_tx, 1),
            })
        })
        .await
    }
}

/// Has `engine` watch a trade from the engine's base height: the deposit may be in a block
/// already, and no tx of a trade of this run is below the base. Idempotent. `ILLEGAL_STATE`
/// before the trade has its txs. The trade is locked on the blocking pool only, since a step may
/// hold it during wallet work.
async fn track_trade(
    engine: Arc<ChainEngine>,
    trade_model: Arc<Mutex<TradeModel>>,
    trade_id: String,
) -> Result<()> {
    if engine.is_tracking(&trade_id) {
        return Ok(());
    }
    run_blocking(move || {
        let tracked = lock_trade_model(&trade_model)?
            .tracked_trade(engine.base_height())
            .map_err(|e| {
                error::status(
                    Reason::IllegalState,
                    format!("the trade has no deposit to watch yet: {e}"),
                )
            })?;
        engine.track(&trade_id, tracked);
        Ok(())
    })
    .await
}

/// Broadcasts a signed trade tx: into the engine's outbox first if there is an engine
/// (write-ahead, ADR-0005 D8), then through the trade wallet, which records it. The error goes to
/// the client, which may retry. A tx the node refused ([`BroadcastRejected`]) leaves the outbox
/// again only if `forget_if_refused`: the deposit, whose peer signatures may be bad. Any other
/// error leaves it queued, as the tx may be on the network. A closing tx always stays queued, as
/// the trade is already closed and the engine must keep submitting it.
async fn broadcast_trade_tx(
    trade_wallet: &dyn TradeWallet,
    chain_engine: Option<&ChainEngine>,
    trade_id: &str,
    tx: &Transaction,
    forget_if_refused: bool,
) -> Result<Txid> {
    let entry = OutboxEntry {
        trade_id: trade_id.to_owned(),
        submission: Submission::Single(tx.clone()),
        parent_fee_rate: None,
        package_fee: None,
    };
    // A tx already queued stays as it is until the network takes a version of it: a retry with
    // other witnesses has the same txid, and must neither replace nor, if refused, remove the
    // entry of the one that may have gone out.
    let engine = chain_engine.filter(|engine| !engine.is_queued(entry.txid()));
    if let Some(engine) = engine {
        engine
            .enqueue(&entry)
            .map_err(|e| outbox_failure(trade_id, &e))?;
    }
    let published = trade_wallet.publish(tx).await;
    let refused = matches!(&published, Err(e) if e.downcast_ref::<BroadcastRejected>().is_some());
    if let Some(engine) = chain_engine {
        let outcome = match &published {
            Ok(_) => SendOutcome::Sent,
            Err(_) if refused => SendOutcome::Refused,
            Err(_) => SendOutcome::Unknown,
        };
        engine.note_send(entry.txid(), outcome);
    }
    if let (true, Some(engine), true) = (refused, engine, forget_if_refused) {
        engine.forget(entry.txid());
    }
    if let (Ok(txid), Some(engine)) = (&published, chain_engine) {
        // The version to resubmit is the one the node took, not a first one whose broadcast had
        // an unknown outcome and whose witnesses may be bad.
        if let Err(e) = engine.requeue(&entry) {
            error!(trade_id, %txid, error = %e, "The accepted tx could not be requeued.");
        }
    }
    published.map_err(|e| status_from(&e))
}

/// A tx that could not be put into the outbox: the detail is logged, and the client gets the
/// store failure of every other step, without table or column names.
fn outbox_failure(trade_id: &str, error: &impl Display) -> Status {
    error!(trade_id, %error, "A tx could not be put into the outbox.");
    error::status(Reason::StoreFailure, "trade store failure")
}

pub(crate) fn trade_not_found(trade_id: &str) -> Status {
    error::status(
        Reason::TradeNotFound,
        format!("missing trade with id: {trade_id}"),
    )
}

/// A tx of a response this daemon encoded.
fn decode_own_tx(bytes: &[u8]) -> Result<Transaction> {
    consensus::deserialize(bytes).map_err(|e| {
        error!(error = %e, "A tx of the daemon's own response does not decode.");
        error::status(Reason::InternalError, "the step failed inside the daemon")
    })
}

/// A chain tip that a call reads before it locks its trade.
#[derive(Clone, Copy, Debug)]
enum TipRead {
    /// Read, `None` without a clock to read it from.
    Read(Option<u32>),
    /// Not read, as the trade had what the tip would start.
    Skipped,
}

/// The tip that a seller's release records, from what was `read` before the trade was locked:
/// none if no tip was read, as the trade kept one then. Refused, to be retried, if the trade
/// keeps none any more: a failed commit since dropped the tip that kept it, and the release would
/// record no `t_F`, which would postpone its Swap Tx (ADR-0002 D4).
fn release_tip_to_record(model: &TradeModel, read: TipRead) -> Result<Option<u32>> {
    match read {
        TipRead::Read(tip) => Ok(tip),
        TipRead::Skipped
            if model.released_tip().is_none() && model.pending_release_tip().is_none() =>
        {
            Err(error::status(
                Reason::DaemonNotReady,
                "the release's chain tip changed while the call waited; retry",
            ))
        }
        TipRead::Skipped => Ok(None),
    }
}

/// Locks a trade model. One whose lock was poisoned by a panicking handler may be half updated,
/// so it is refused rather than used: the trade is quarantined, the others go on.
pub(crate) fn lock_trade_model(
    trade_model: &Mutex<TradeModel>,
) -> Result<MutexGuard<'_, TradeModel>> {
    trade_model.lock().map_err(|_| quarantined())
}

/// Refuses a step of a setup aborted while the step waited for the trade's lock (ADR-0004 D5):
/// the abort runs under that lock and marks the trade before its write, so a step that holds it
/// and finds no abort signs and locks coins only for a setup that is not aborted.
fn refuse_if_aborted(durable: &DurableTrades, trade_id: &str) -> Result<()> {
    durable.unavailable(trade_id).map_or(Ok(()), Err)
}

/// Refuses a new step of a degraded trade (ADR-0004 D3, INV-0004-16), which is watch-only: a
/// step signs the trade's txs, releases a key share or decides to post the Warning Tx, and a
/// degraded trade's stored values may hold a lock this binary does not trust. The chain driver
/// still sends the trade's stored txs and closes on the chain's moves, the closure-time Penalty Tx
/// of a Swap Tx that revealed the peer's share included, as that signature rests on the full key
/// alone. The one exempt step is the seller's keyless forced close, which only queues the stored
/// Swap Tx after the share left at F (`is_sellers_keyless_forced_close`). A step completed earlier
/// in this run is answered from the store; a trade degraded at load has no such step.
fn refuse_if_degraded(durable: &DurableTrades, trade_id: &str) -> Result<()> {
    if durable.is_degraded(trade_id) {
        return Err(DaemonError::new(
            Reason::TradeDegraded,
            "the trade is degraded: its stored txs are still sent and the peer's moves answered, \
             but none of its txs is signed anew and no key share is released",
        )
        .into());
    }
    Ok(())
}

/// The seller's `CloseTrade` without a key share or Swap Tx, and with no stored peer share: the
/// forced close, legal only from `SellerReadyToRelease`, which queues the stored Swap Tx and signs
/// nothing; the share its response carries left at F. A degraded seller's one exit of its own.
fn is_sellers_keyless_forced_close(request: &CloseTradeRequest, model: &TradeModel) -> bool {
    !model.am_buyer()
        && request.my_output_peers_prv_key_share.is_none()
        && model.peer_private_key_share_for_my_output().is_none()
}

/// Refuses `CloseTradeRequest.swapTx` in every build, before the replay lookup and any
/// change. The chain engine reads the seller's share from the Swap Tx it sees on chain itself;
/// a client-supplied one let a seller with the buyer's share close Forced, with a Swap Tx on
/// chain, where a key-path cooperative close was possible. The field stays in the message so
/// that a client that sets it is refused, not served a keyless forced close: a daemon drops an
/// unknown field.
fn refuse_supplied_swap_tx(request: &CloseTradeRequest) -> Result<()> {
    if request.swap_tx.is_some() {
        return Err(error::status(
            Reason::InvalidRequest,
            "CloseTradeRequest.swapTx is not accepted: the daemon reads the Swap Tx from the chain",
        ));
    }
    Ok(())
}

/// As [`lock_trade_model`], without waiting for the lock.
fn refuse_if_quarantined(trade_model: &Mutex<TradeModel>) -> Result<()> {
    if trade_model.is_poisoned() {
        return Err(quarantined());
    }
    Ok(())
}

fn quarantined() -> Status {
    DaemonError::new(
        Reason::TradeQuarantined,
        "trade state is unusable after an earlier failure",
    )
    .with_cause("lock poisoned")
    .into()
}

/// Runs `step` on the blocking pool. A panic in it is an `INTERNAL_ERROR` of unknown outcome,
/// and its trade, whose lock it poisoned, is quarantined (see [`lock_trade_model`]).
async fn run_blocking<Res: Send + 'static>(
    step: impl FnOnce() -> Result<Res> + Send + 'static,
) -> Result<Res> {
    tokio::task::spawn_blocking(step)
        .await
        .map_err(|e| ended_abnormally(&e))?
}

fn ended_abnormally(e: &tokio::task::JoinError) -> Status {
    error!("A trade step ended abnormally: {e}");
    DaemonError::new(Reason::InternalError, "the step failed inside the daemon")
        .with_cause(if e.is_panic() { "panic" } else { "cancelled" })
        .into()
}

/// What an `InitTrade` for an id finds: its stored response if an equal request created the
/// trade, else `TRADE_ALREADY_EXISTS` if the trade exists, else nothing.
fn init_trade_replay(
    steps: &StepStore,
    trade_models: &TradeModelMemoryStore,
    request: &PubKeySharesRequest,
) -> Result<Option<PubKeySharesResponse>> {
    let already_exists = || {
        error::status(
            Reason::TradeAlreadyExists,
            format!("trade already exists: {}", request.trade_id),
        )
    };
    match steps.lookup(&request.trade_id, request.step())? {
        Replay::Stored(response) => Ok(Some(response)),
        Replay::Conflict => Err(already_exists()),
        Replay::New if trade_models.get_trade_model(&request.trade_id).is_some() => {
            Err(already_exists())
        }
        Replay::New => Ok(None),
    }
}

/// The refusal of a call that needs the chain engine in a daemon that runs none.
const NO_CHAIN_ENGINE: &str = "no chain engine runs: start musigd with --chain-watch for a \
    Bitcoin Core node, or on regtest with a --wallet-peer for compact block filters";

/// A fee rate of a request, refused outside the floor and the cap (INV-0003-01), with the
/// message the model gives the same refusal.
fn request_fee_rate(sat_per_kwu: u64, field: &str) -> Result<FeeRate> {
    let rate = FeeRate::from_sat_per_kwu(sat_per_kwu);
    fees::check_fee_rate(rate).map_err(|_| {
        Status::from(
            DaemonError::new(Reason::InvalidRequest, "fee rate out of bounds").with_field(field),
        )
    })
}

/// A fee rate range a peer sent, refused unless well formed (ADR-0003 D2).
fn peer_fee_rate_range(bounds: &FeeRateBounds, field: &str) -> Result<FeeRateRange> {
    FeeRateRange::new(
        FeeRate::from_sat_per_kwu(bounds.min_sat_per_kwu),
        FeeRate::from_sat_per_kwu(bounds.max_sat_per_kwu),
    )
    .map_err(|e| {
        Status::from(DaemonError::new(Reason::InvalidPeerData, e.to_string()).with_field(field))
    })
}

const fn fee_rate_bounds(range: FeeRateRange) -> FeeRateBounds {
    FeeRateBounds {
        min_sat_per_kwu: range.min().to_sat_per_kwu(),
        max_sat_per_kwu: range.max().to_sat_per_kwu(),
    }
}

/// The fee rate agreement a new trade starts with (ADR-0003 D2), from the daemon's fresh
/// `estimate`: none without `negotiation`, which only a test network allows (INV-0003-02, -03);
/// for a taker its own ranges around the deposit and the prepared estimate; for a maker the
/// taker's ranges and the rates it accepts in them. Pure, and run before any key exists, so a
/// refusal leaves nothing behind.
fn negotiate_fee_rates(
    role: Role,
    negotiation: Option<&FeeRateNegotiation>,
    estimate: FeeRate,
    network: Network,
) -> Result<Option<FeeAgreement>> {
    const DEPOSIT_RANGE: &str = "feeRateNegotiation.peersDepositTxFeeRateRange";
    const PREPARED_RANGE: &str = "feeRateNegotiation.peersPreparedTxFeeRateRange";
    let Some(negotiation) = negotiation else {
        if network == Network::Bitcoin {
            return Err(DaemonError::new(
                Reason::InvalidRequest,
                "a mainnet trade negotiates its fee rates",
            )
            .with_field("feeRateNegotiation")
            .into());
        }
        return Ok(None);
    };
    let user_max = negotiation
        .max_fee_rate
        .map(|max| request_fee_rate(max, "feeRateNegotiation.maxFeeRate"))
        .transpose()?;
    let deposit_estimate = fees::deposit_estimate(estimate);
    let is_maker = matches!(role, Role::SellerAsMaker | Role::BuyerAsMaker);
    let peers_ranges = (
        negotiation.peers_deposit_tx_fee_rate_range.as_ref(),
        negotiation.peers_prepared_tx_fee_rate_range.as_ref(),
    );
    let misplaced = |why: &str, field: &str| {
        Err(Status::from(
            DaemonError::new(Reason::InvalidRequest, why).with_field(field),
        ))
    };
    match (is_maker, peers_ranges) {
        (false, (None, None)) => Ok(Some(FeeAgreement {
            deposit_range: fees::own_range(deposit_estimate, user_max),
            prepared_range: fees::own_range(estimate, user_max),
            rates: None,
        })),
        (false, _) => misplaced("a taker passes no peer fee rate range", DEPOSIT_RANGE),
        (true, (Some(deposit), Some(prepared))) => {
            let deposit_range = peer_fee_rate_range(deposit, DEPOSIT_RANGE)?;
            let prepared_range = peer_fee_rate_range(prepared, PREPARED_RANGE)?;
            let accept = |range: &FeeRateRange, own_estimate: FeeRate, field: &str| {
                fees::accept_peer_range(range, own_estimate, user_max).map_err(|e| {
                    Status::from(
                        DaemonError::new(
                            Reason::FeeRateMismatch,
                            format!("no common fee rate with the taker: {e}"),
                        )
                        .with_field(field),
                    )
                })
            };
            let rates = AgreedFeeRates {
                deposit: accept(&deposit_range, deposit_estimate, DEPOSIT_RANGE)?,
                prepared: accept(&prepared_range, estimate, PREPARED_RANGE)?,
            };
            Ok(Some(FeeAgreement {
                deposit_range,
                prepared_range,
                rates: Some(rates),
            }))
        }
        (true, (None, _)) => misplaced("a maker passes both of the taker's ranges", DEPOSIT_RANGE),
        (true, (Some(_), None)) => {
            misplaced("a maker passes both of the taker's ranges", PREPARED_RANGE)
        }
    }
}

/// Puts what the trade's negotiation gives its trader to send into `response`: a taker's ranges,
/// a maker's accepted rates.
const fn answer_fee_rates(response: &mut PubKeySharesResponse, agreement: Option<FeeAgreement>) {
    let Some(agreement) = agreement else {
        return;
    };
    match agreement.rates {
        None => {
            response.deposit_tx_fee_rate_range = Some(fee_rate_bounds(agreement.deposit_range));
            response.prepared_tx_fee_rate_range = Some(fee_rate_bounds(agreement.prepared_range));
        }
        Some(rates) => {
            response.deposit_tx_fee_rate = Some(rates.deposit.to_sat_per_kwu());
            response.prepared_tx_fee_rate = Some(rates.prepared.to_sat_per_kwu());
        }
    }
}

/// The rate of a fresh estimate, which a new trade needs (ADR-0003 D1, the fourth `InitTrade`
/// precondition of ADR-0009 D3): its fee rate ranges come from it.
fn fresh_estimate(estimate: FeeEstimate) -> Result<FeeRate> {
    match estimate {
        FeeEstimate::Fresh(rate) => Ok(rate),
        FeeEstimate::Stale(_) | FeeEstimate::Missing => Err(error::status(
            Reason::FeeEstimateStale,
            "no fresh fee estimate: push one with SetFeeRateEstimate",
        )),
    }
}

/// The longest trade id `InitTrade` takes, in bytes. Each id gets a row of the trade store that
/// outlives a restart, so its size is bounded; bisq2's ids are far shorter.
pub(crate) const MAX_TRADE_ID_LEN: usize = 256;

/// Refuses an empty trade id or one longer than [`MAX_TRADE_ID_LEN`].
fn check_trade_id(trade_id: &str) -> Result<()> {
    if trade_id.is_empty() {
        return Err(
            DaemonError::new(Reason::InvalidRequest, "trade id must not be empty")
                .with_field("tradeId")
                .into(),
        );
    }
    if trade_id.len() > MAX_TRADE_ID_LEN {
        return Err(DaemonError::new(
            Reason::InvalidRequest,
            format!("trade id must not be longer than {MAX_TRADE_ID_LEN} bytes"),
        )
        .with_field("tradeId")
        .into());
    }
    Ok(())
}

/// Whether trades may run on `network`. Only test networks: the daemon is not ready for real
/// coins yet.
///
/// Do not allow [`Network::Bitcoin`] until:
/// - the trade store of ADR-0004 is complete: a trade's state and the outbox survive a restart once
///   musigd runs with `--wallet-dir`, but the client cannot yet reconcile its view with the
///   daemon's (`ReconcileTrade` and the unreconciled gate of D7), so a store restored from an older
///   copy is not detected (no `StaleStore`; the chain driver sets only `Reorged` and
///   `ConflictingWarning`); a retried call gets its stored response only within one run, as the
///   step store is not in the trade record (D3); closed trades are never erased and aborted setup
///   rows never pruned (D10, `SETUP_TTL`); and a migration makes no copy of the store first (D9);
/// - one daemon runs per wallet: the trade store is in the locked `--data-dir`, so a second musigd
///   on that directory exits before it opens the store (INV-0004-15), but nothing stops two daemons
///   with different data directories on one `--wallet-dir`, whose sweep of stray coin locks would
///   release the other's trade coins;
/// - a trade whose record does not load, and every trade of a store that does not open, is watched
///   and alerted on (`degraded` and `quarantined` of ADR-0004 D3): today such a trade is not
///   watched at all, so a peer's Warning Tx would go unanswered; a served trade whose chain watch
///   cannot be set up again, or whose stored outbox entry does not load, is reported `degraded` by
///   `GetTradeStatus`, but its watch is not rebuilt, the entry is not sent, and no alert reaches
///   `SubscribeTradeChainStatus`;
/// - the store's loss is covered: it is the only copy of each trade's key shares and signatures
///   (the seed words give its key, not its contents), so the user needs a documented backup, and a
///   store that is gone must be told from a new install instead of starting empty;
/// - `PublishDepositTx` returns once the deposit is durable and submits it in the background
///   (ADR-0005 D5); it still waits for the node, which is not done yet;
/// - the reserved coins of a committed trade that never spends them are released: a setup that its
///   own `SignDepositTx` did not commit is released by `AbortTradeSetup`, at `SETUP_TTL` and at a
///   restart (ADR-0004 D5), and a maker's deposit inputs by the deposit timeout's reclaim, but
///   those of a trade closed cooperatively before its deposit was published, or moved on by its own
///   step before its deposit confirmed, stay locked; and the aborted setup rows and their in-memory
///   marks, one per setup a taker starts, are never pruned (D10);
/// - a replaced or dropped deposit is noticed, reported to the client, and its wallet record and
///   coin reservation released;
/// - the daemon checks the deposit's confirmation before it releases a key share, or the protocol
///   ADR records that the client owns that check;
/// - trade funding uses only confirmed coins and does not force in imported ones, and trade
///   addresses are never handed out twice;
/// - the network of the Bitcoin Core node is checked against the wallet's;
/// - ADR-0001 open points 1 and 6 are signed off (Redirect Tx nSequence 1 and version 3), the
///   fee-bumping child of the Redirect Tx anchor is built as a TRUC child (version 3, at most 1000
///   vB), and the daemon checks at runtime that its node relays TRUC txs (Bitcoin Core 28+) and the
///   prepared tx fee floor (`protocol::fees::FEE_RATE_FLOOR`);
/// - a chain engine watches every open trade on the default compact-filter backend (ADR-0005 D3
///   (a)), not only behind `--chain-watch` on a Bitcoin Core node, and that backend gives
///   `PublishWarningTx` and `SignCustomPayoutTx` a relay floor, or the maintainers decide on a
///   static one: without a floor the steps refuse every Warning Tx and every new custom payout
///   signature (`CHAIN_BACKEND_UNAVAILABLE`, ADR-0006 D4);
/// - the Redirect reserve of ADR-0003 D4 (e) is proven on the default compact-filter backend: the
///   reserve child confirms through `submitpackage` on a Bitcoin Core node (INV-0003-11), and a
///   Core node takes the chain driver's replacement of that child while its parent is in the
///   mempool, but the bip157 package path is unrun (INV-0005-14); a Redirect Tx that no funding can
///   lift raises no alert with the amount needed (D4 (f)), only a warning log with the last
///   funding's error; a reorg that takes the peer's Warning Tx out and puts it back is not run
///   against the package (INV-0003-11, INV-0001-25); a replacement child that a node refuses leaves
///   the refused package and its fee queued, so the next bump is priced from that fee and not from
///   the child the node kept, which no test drives as the mock chain has no RBF; the replacement's
///   bump clock lives in memory, so a restart starts the interval again; a reserve that the stored
///   deposit no longer shows, and a spend of BP or SP that fits no class, keep the reserve held
///   with a log line only, and nothing tells the user; a signed Deposit Tx that never confirms and
///   none of whose inputs another tx spends keeps the reserve held, on an outpoint that may never
///   exist, with no automatic exit, beside the deposit inputs that stay locked for the same reason:
///   the case of a trader that moved the trade on before the Deposit Tx confirmed (its own E or F,
///   a Custom Payout, its own Warning Tx), which sends no reclaim (ADR-0005 D7), and of a trade
///   signed without a deposit clock (a build with the reserve but not the deposit timeout, never
///   shipped); the release is stored for good, so a reorg deeper than `FINAL_DEPTH` that undoes the
///   releasing spend and lets the Deposit Tx confirm leaves its reserve unheld; the child's output
///   does not inherit the reservation; the reserve does not bump a stuck Deposit Tx (D4 (e) "Use",
///   which the ADR calls fund-safe without it); and a daemon without a chain engine pays and holds
///   no reserve, as nothing would spend or release it, while a hold taken under an engine stays
///   until a daemon with one opens the store again;
/// - the custom payout of ADR-0006 is run past the maintainers and bisq2: a daemon without a chain
///   engine signs it without seeing the Deposit Tx confirmed or BP and SP unspent (D1), as it has
///   no chain view; the fee rate is the request's, within the floor, the cap, the presigned budget
///   and the node's relay floor, not the prepared rate of D3 (ADR-0006 amendment), so both clients
///   must send the same one or their txids differ, and nothing binds it to the live fee estimate
///   (ADR-0006 Open point 10); the peer's PSBT is verified against our own signed PSBT only, and a
///   trader that never calls `CustomCloseTrade` closes at one confirmation, with no alert while the
///   payout is unconfirmed past the warning lock (D5 residual risk); and no RPC lets an arbitrator
///   see a trade's chain (`GetTxStatus`, ADR-0005 D9, ADR-0006 D9), whose gate stays closed;
/// - the Swap Tx's CPFP child is bumped again as the market moves, by the chain driver or by
///   `BumpFee` (which needs a Swap Tx kind, a proto addition for the bisq2 sync), or the
///   maintainers accept the residual (ADR-0002 D4): today the driver builds the child once, at the
///   target of the block it builds it in, and none without a relay floor, so a Swap Tx whose
///   package falls behind a rising market within `swap_margin` can lose to the buyer's Warning Tx
///   and leave the seller only the Redirect Tx; a regtest test checks the child on Bitcoin Core
///   with the seller's wallet, the driver's sending of it is checked on the mock chain only;
/// - the reclaim of a timed-out deposit is rebuilt at a rising rate within the spend cap, or the
///   maintainers accept its residuals (ADR-0005 D7, open point 15): today it is built once, so a
///   fee market that rises after the build, or a Deposit Tx the taker pins with descendants (BIP
///   125 rule 3), keeps the maker's coins locked until mempools drop the Deposit Tx, at no cost to
///   a taker whose pinned package never confirms; and with no mempool view the reclaim always pays
///   what replaces the Deposit Tx, so a taker that signs and withholds it costs the maker about the
///   Deposit Tx's fee per trade (a first reclaim at the market rate and a rebuild at the
///   replace-rate on `Conflict` or `FeeTooLow` needs that same rebuild);
/// - bisq2 sends the Swap Tx outputs hash (`PartialSignaturesMessage` field 8), without which a
///   buyer refuses every trade;
/// - a trade negotiates its fee rates only when bisq2 sets `feeRateNegotiation` (ADR-0003 D2,
///   INV-0003-02, INV-0003-03; bisq2 carries the ranges and rates in its setup messages), and a
///   trade without it takes any rate within the bounds, which `InitTrade` refuses on mainnet (a
///   unit test of `negotiate_fee_rates` pins it, as `trades_allowed_on` stops `InitTrade` first:
///   opening mainnet adds the same test over a mainnet trade wallet); of the budgets only the
///   presigned one is enforced (`compute_unsigned_prepared_txs`), not the deposit's, so until it
///   is, a client's pushed estimate (`SetFeeRateEstimate`), which no plausibility check bounds
///   below the cap, is trusted for the deposit rate, as a lower bound of the `PublishWarningTx`
///   target, and as the market input of the chain driver's Penalty, claim and Redirect child
///   targets, each within its spend cap;
/// - `BumpFee` bounds neither the steps a client creates (one per tx kind and target) nor the coins
///   it locks: a replacement takes the coins of the child it replaces first, and when it needs
///   others the replaced child's stay locked until a later sync of the chain driver, or the store's
///   next open, releases them;
/// - the child of our Warning Tx is re-bumped by the daemon as the market and the deadline move
///   (`should_bump`, `bump_target`): it is built by `PublishWarningTx` and rebuilt only on a
///   client's `BumpFee` (within the spend cap, unlike the manual bump of ADR-0003 D4 (h)); a queued
///   package whose child can no longer be mined (its coin spent by another instance on the seed or
///   reorged out, as a child may take a coin of one confirmation) goes out as its parent alone only
///   when the parent pays the relay floor, else it waits for a client's `BumpFee`;
/// - the bump clocks of the Penalty Tx and the script-path claim are persisted (ADR-0003 D4 (d), "a
///   restart resumes from the persisted target"): the chain driver keeps them in memory, so a
///   restart starts the interval again;
/// - the maintainers ratify the Penalty Tx's fee cap, which the chain driver applies
///   (`max_penalty_fee_rate`, the spend cap of ADR-0003 D4 (d)) while `sign_penalty_tx` signs up to
///   the cap rate of INV-0001-11 (ADR-0003 open point 11);
/// - the claim lock C = 1440 ships only with the check that rejects a peer of another lock profile
///   before the nonce round (INV-0001-27) and the matching bump of bisq2's `MuSigProtocol.VERSION`
///   next to `TIMELOCK_PROFILE_DIGEST` (INV-0002-06): until then an old and a new daemon fail at
///   signature aggregation, safely but with no typed reason;
/// - the maintainers ratify the release-gated values of ADR-0002 and ADR-0003 (the lock profile,
///   the timing margins, the fee floor, cap, budgets and bump policy) and the deviation that a
///   daemon with `--chain-watch` reads the fee estimate from its Bitcoin Core node while the client
///   pushed no fresh one (`SetFeeRateEstimate`, ADR-0003 D1); the bump target trusts that node's
///   estimate and relay floor up to the cap rate, as ADR-0003 open point 2 adopts no plausibility
///   filter, and takes a stale estimate as a lower bound for as long as the node fails, with no
///   maximum age (D4 (d), "the last known"); and a change of a profile's timing margins comes with
///   a restore migration or a per-record policy, as a stored trade whose locks do not fit the
///   running binary's margins loads `degraded`: watched and answered with its stored txs, but every
///   step that signs or releases a key share is refused (ADR-0004 D3);
/// - the trade flow shows users the presence the locks rest on (bisq2): a trader is online, with
///   its node synced, within `C - 1 - response_margin` blocks of a peer's Warning Tx (about nine
///   days on mainnet), or the peer's Claim Tx can take the escrow; a seller who goes away after
///   releasing its key share (message F) past `h_D + W` can lose the escrow or keep only the
///   Redirect Tx (ADR-0002); and a seller who releases F at or after the cutoff (zones B and C of
///   ADR-0002 D4) races the buyer's Warning Tx with its Swap Tx and can lose its funds the same
///   way, so bisq2 warns before such a release.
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
        let deadline = self.wait_limit.after(Instant::now());
        handle_request_async(request, |request| async move {
            let trade_wallet = Arc::clone(self.trade_wallet()?);
            // The first precondition of ADR-0009 D3: STORE_LOCKED until the wallet is open.
            self.trades_ready_by(deadline).await?;
            check_trade_id(&request.trade_id)?;
            // A stored trade that is not served: an aborted setup is SETUP_ABORTED (ADR-0009 D4),
            // an unloadable record TRADE_QUARANTINED, and so is every id that the daemon does not
            // know while a stored one cannot be read.
            if let Some(refused) = self.durable.unavailable(&request.trade_id) {
                return Err(refused);
            }
            // A replay is answered from its stored step without the estimate (ADR-0009 D3), so
            // it never waits for a fetch from the node.
            if let Some(response) = init_trade_replay(&self.steps, &self.trade_models, &request)? {
                return Ok(response);
            }
            // Read before the wallet is locked, as a fetch from the node can take its timeout.
            let estimate = self.fee_estimator.estimate(Instant::now()).await;
            let (steps, trade_models, durable, setup_starts) = (
                Arc::clone(&self.steps),
                Arc::clone(&self.trade_models),
                Arc::clone(&self.durable),
                Arc::clone(&self.setup_starts),
            );
            run_blocking(move || {
                // Checked again before waiting for the wallet, and under its lock, which every
                // init takes: so a concurrent init of the same id takes no key either.
                if let Some(response) = init_trade_replay(&steps, &trade_models, &request)? {
                    return Ok(response);
                }
                // TODO(cap open trades): Nothing caps the number of trades.
                let mut wallet = durable.lock_reconciled(
                    &trade_models,
                    &*trade_wallet,
                    deadline,
                    Some(&request.trade_id),
                )?;
                // An abort, which takes the wallet lock too, may have ended the setup meanwhile
                // and dropped its model and stored steps: its id is never set up again.
                if let Some(refused) = durable.unavailable(&request.trade_id) {
                    return Err(refused);
                }
                if let Some(response) = init_trade_replay(&steps, &trade_models, &request)? {
                    return Ok(response);
                }
                let current_block_height = trade_wallet.tip_height().ok_or_else(|| {
                    error::status(
                        Reason::DaemonNotReady,
                        "the trade wallet has not synced with the chain yet (musigd syncs it \
                         only with a --wallet-peer)",
                    )
                })?;
                let role: Role = request.my_role.try_proto_into()?;
                let negotiated = negotiate_fee_rates(
                    role,
                    request.fee_rate_negotiation.as_ref(),
                    fresh_estimate(estimate)?,
                    trade_wallet.network(),
                )?;
                let mut trade_model =
                    TradeModel::new(request.trade_id.clone(), role, trade_wallet.network());
                if let Some(agreement) = negotiated {
                    trade_model.set_fee_agreement(agreement);
                }
                trade_model.set_start_height(current_block_height);
                trade_model.init_my_key_shares(&mut *wallet)?;
                let my_key_shares = trade_model.my_key_shares()?;
                let mut response = PubKeySharesResponse {
                    buyer_output_pub_key_share: my_key_shares.buyer_payout.serialize().into(),
                    seller_output_pub_key_share: my_key_shares.seller_payout.serialize().into(),
                    multisig_script_key: my_key_shares.multisig_script.serialize().into(),
                    current_block_height,
                    ..PubKeySharesResponse::default()
                };
                answer_fee_rates(&mut response, negotiated);
                // The setup row first, so that a restart answers the trade as aborted, not as
                // unknown; then the response, so that a lookup that finds the trade also finds it.
                durable.add_setup(&trade_model)?;
                steps.record(&request.trade_id, request.step(), &response);
                if !trade_models.add_trade_model(trade_model) {
                    return Err(error::status(
                        Reason::TradeAlreadyExists,
                        "trade already exists",
                    ));
                }
                setup_starts.start(&request.trade_id);
                Ok(response)
            })
            .await
        })
        .await
    }

    #[instrument(skip_all)]
    async fn get_nonce_shares(
        &self,
        request: Request<NonceSharesRequest>,
    ) -> Result<Response<NonceSharesMessage>> {
        let deadline = self.wait_limit.after(Instant::now());
        // Only the chain driver sends a Redirect Tx and spends the reserve on it, and only it ends
        // the reserve's hold (ADR-0003 D4 (e)): a daemon without a chain engine pays and holds no
        // reserve, which nothing could use or release.
        let with_reserve = self.chain_engine.is_some();
        self.handle_musig_wallet_request(request, deadline, move |request, trade_model, wallet| {
            // Every rate is checked before the first setter, so a refused request changes nothing.
            // 0 is the unset field: every client sends the bound, also to a daemon that sizes no
            // reserve (ADR-0003 D4 (e)).
            if !(1..=fees::MAX_REDIRECT_RECEIVERS).contains(&request.redirect_receiver_bound) {
                return Err(DaemonError::new(
                    Reason::InvalidRequest,
                    format!(
                        "redirectReceiverBound must be 1 to {}",
                        fees::MAX_REDIRECT_RECEIVERS
                    ),
                )
                .with_field("redirectReceiverBound")
                .into());
            }
            let rates = AgreedFeeRates {
                deposit: request_fee_rate(request.deposit_tx_fee_rate, "depositTxFeeRate")?,
                prepared: request_fee_rate(request.prepared_tx_fee_rate, "preparedTxFeeRate")?,
            };
            trade_model.check_fee_rates(rates)?;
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
            trade_model.set_deposit_tx_fee_rate(rates.deposit)?;
            trade_model.set_prepared_tx_fee_rate(rates.prepared)?;
            trade_model.agree_fee_rates(rates)?;
            trade_model.set_trade_fee_receiver(request.trade_fee_receiver.try_proto_into()?)?;
            if with_reserve {
                trade_model.set_redirect_receiver_bound(request.redirect_receiver_bound)?;
            }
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
            let release = request.buyer_ready_to_release;
            if release {
                trade_model.set_buyer_ready_to_release()?;
            } else {
                let peer_nonce_shares = request.peers_nonce_shares
                    .ok_or_else(|| missing_field("peersNonceShares"))?;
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
            let mut my_partial_signatures = trade_model.my_partial_signatures_on_peer_txs()?;
            // A setup call repeated after a restart gets the setup answer, also in the buyer's
            // `BuyerReadyToRelease`: its signature of the Swap Tx goes out on release only.
            if !release && trade_model.am_buyer() {
                my_partial_signatures.swap_tx_input_partial_signature = None;
            }

            Ok(my_partial_signatures.into())
        }).await
    }

    #[instrument(skip_all)]
    async fn sign_deposit_tx(
        &self,
        request: Request<DepositTxSignatureRequest>,
    ) -> Result<Response<DepositPsbt>> {
        let deadline = self.wait_limit.after(Instant::now());
        let trade_id = request.get_ref().trade_id.clone();
        // The tip is read before the trade changes, so a chain backend without one fails the
        // call with nothing done. It starts the deposit timeout, and the trade is tracked from it
        // once signed, on both sides, before the client can publish the deposit (the side that
        // does not publish never calls PublishDepositTx, and a later tip would miss the
        // deposit's block).
        let untracked = self
            .chain_engine
            .as_ref()
            .is_some_and(|engine| !engine.is_tracking(&trade_id));
        let clock_tip = self
            .clock_tip_if(&trade_id, move |m| untracked || m.deposit_clock_due())
            .await?;
        let tracking_tip = clock_tip.filter(|_| untracked);
        let response = self.handle_musig_wallet_request(request, deadline, move |request, trade_model, wallet| {
            let peers_partial_signatures = request.peers_partial_signatures
                .ok_or_else(|| missing_field("peersPartialSignatures"))?;
            if trade_model.am_buyer() {
                let sighash = peers_partial_signatures.swap_tx_input_sighash.as_ref()
                    .ok_or_else(|| missing_field("peersPartialSignatures.swapTxInputSighash"))?;
                let outputs_hash = peers_partial_signatures.swap_tx_outputs_hash.as_deref()
                    .map(TryProtoInto::try_proto_into).transpose()?;
                trade_model.sign_swap_tx_input_partial((&sighash[..]).try_proto_into()?, outputs_hash)?;
            }
            trade_model.set_peer_partial_signatures_on_my_txs(&peers_partial_signatures.try_proto_into()?)?;
            trade_model.aggregate_partial_signatures()?;
            trade_model.compute_my_signed_prepared_txs()?;
            if let Some(tip) = clock_tip {
                trade_model.start_deposit_clock(tip);
            }
            trade_model.sign_deposit_psbt(wallet)?;
            let deposit_psbt = trade_model.deposit_psbt()?;

            Ok(DepositPsbt { deposit_psbt: deposit_psbt.serialize() })
        }).await?;
        if let Some(tip) = tracking_tip {
            // The trade is signed, so the response must reach the client. A failure here is a
            // bug; PublishDepositTx and SubscribeTradeChainStatus track the trade from the
            // engine's base height instead.
            if let Err(e) = self.track_trade_from(&trade_id, tip).await {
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
            let trade_wallet = Arc::clone(self.trade_wallet()?);
            self.trades_ready().await?;
            let trade_model = self.trade_model(&request.trade_id)?;
            refuse_if_degraded(&self.durable, &request.trade_id)?;
            self.refuse_if_deposit_timed_out(&request.trade_id).await?;
            let peers_deposit_psbt: Psbt = request
                .peers_deposit_psbt
                .ok_or_else(|| missing_field("peersDepositPsbt"))?
                .deposit_psbt
                .try_proto_into()?;
            // Broadcast before returning, as the client need not consume the stream. The task
            // is the runtime's, not the request's, so that a cancelled call cannot split the
            // broadcast from keeping the signatures the network accepted (INV-0009-11).
            // TODO(ADR-0005 D5): Return once the outbox entry is durable and submit in the
            //  background; the synchronous answer codes the tests pin change with it.
            let publish = tokio::spawn(publish_deposit_tx(
                Arc::clone(&trade_wallet),
                self.chain_engine.clone(),
                Arc::clone(&self.durable),
                request.trade_id.clone(),
                trade_model,
                peers_deposit_psbt,
            ));
            let txid = publish.await.map_err(|e| ended_abnormally(&e))??;

            Ok(tx_confirmation_status_stream(trade_wallet, request.trade_id, txid).box_traced())
        })
        .await
    }

    type SubscribeTxConfirmationStatusStream = TracedResultStream<TxConfirmationStatus>;

    #[instrument(skip_all)]
    async fn subscribe_tx_confirmation_status(
        &self,
        request: Request<SubscribeTxConfirmationStatusRequest>,
    ) -> Result<Response<Self::SubscribeTxConfirmationStatusStream>> {
        handle_request_async(request, |request| async move {
            // Checked before the trade, as no trade can exist without the wallet.
            let trade_wallet = Arc::clone(self.trade_wallet()?);
            self.trades_ready().await?;
            let trade_model = self.trade_model(&request.trade_id)?;
            // Keyed on the txid: the maker never needs the fully signed tx, and its wallet picks
            // the tx up from the chain. Off the async workers, as a step may hold the trade.
            let txid =
                run_blocking(move || Ok(lock_trade_model(&trade_model)?.deposit_txid()?)).await?;

            Ok(tx_confirmation_status_stream(trade_wallet, request.trade_id, txid).box_traced())
        })
        .await
    }

    type SubscribeTradeChainStatusStream = TracedResultStream<TradeChainStatusProto>;

    #[instrument(skip_all)]
    async fn subscribe_trade_chain_status(
        &self,
        request: Request<SubscribeTradeChainStatusRequest>,
    ) -> Result<Response<Self::SubscribeTradeChainStatusStream>> {
        handle_request_async(request, |request| async move {
            self.trades_ready().await?;
            let engine = self
                .chain_engine
                .as_ref()
                .ok_or_else(|| error::status(Reason::IllegalState, NO_CHAIN_ENGINE))?;
            self.track_trade(&request.trade_id).await?;
            let statuses = engine.subscribe(&request.trade_id);
            let trade_id = request.trade_id;

            Ok(chain_status_stream(statuses)
                .on_drop(move || debug!(trade_id, "Trade chain status stream has been dropped."))
                .box_traced())
        })
        .await
    }

    #[instrument(skip_all)]
    async fn get_trade_status(
        &self,
        request: Request<GetTradeStatusRequest>,
    ) -> Result<Response<TradeStatus>> {
        handle_request_async(request, |request| async move {
            self.trades_ready().await?;
            let trade_id = request.trade_id;
            if let Some(trade_model) = self.trade_models.get_trade_model(&trade_id) {
                // Off the async workers, as a step may hold the trade during wallet work.
                let durable = Arc::clone(&self.durable);
                let engine = self.chain_engine.clone();
                return run_blocking(move || {
                    let chain = engine
                        .as_ref()
                        .and_then(|e| e.subscribe(&trade_id).borrow().clone());
                    let queued = engine
                        .as_ref()
                        .map(|e| e.queued_for(&trade_id))
                        .unwrap_or_default();
                    let trade_model = lock_trade_model(&trade_model)?;
                    let state = trade_model.state();
                    let status = if state == TradeState::Init || !durable.is_stored(&trade_id) {
                        "setup"
                    } else if durable.is_degraded(&trade_id) {
                        "degraded"
                    } else if matches!(state, TradeState::Deposit | TradeState::BuyerReadyToRelease)
                        && !durable.is_settled(&trade_id)
                    {
                        // A custom payout signature may be in the store, and a client reads from
                        // `live` without a payout that there is none.
                        "unsettled"
                    } else {
                        "live"
                    };
                    Ok(TradeStatus {
                        status: status.to_owned(),
                        state: state.stored_name().to_owned(),
                        error_state: trade_model
                            .error_state()
                            .map_or("", TradeErrorState::stored_name)
                            .to_owned(),
                        state_seq: durable.state_seq(&trade_id),
                        // Only a daemon with a chain engine reclaims.
                        deposit_deadline: engine
                            .as_ref()
                            .and(trade_model.reclaim_deadline())
                            .unwrap_or(0),
                        deposit_timeout: deposit_timeout(&trade_model, chain.as_ref(), &queued)
                            .to_owned(),
                        swap_due_tip: swap_due_tip(&trade_model, chain.as_ref()),
                        warning_obligations_ended: status == "live"
                            && chain
                                .as_ref()
                                .is_some_and(TradeChainStatus::warning_obligations_ended),
                        trade_id,
                        custom_payout: trade_model.custom_payout().map(
                            |(tx, fee_rate, finalized)| CustomPayoutStatus {
                                tx_id: tx.compute_txid().to_string(),
                                buyers_payout_amount_including_fee: output_sats(tx, 0),
                                sellers_payout_amount_including_fee: output_sats(tx, 1),
                                fee_rate: fee_rate.to_sat_per_kwu(),
                                finalized,
                                send_state: custom_payout_send_state(
                                    &trade_model,
                                    chain.as_ref(),
                                    engine.as_deref(),
                                )
                                .to_owned(),
                            },
                        ),
                    })
                })
                .await;
            }
            let unavailable = self
                .durable
                .unavailable_kind(&trade_id)
                .ok_or_else(|| trade_not_found(&trade_id))?;
            Ok(TradeStatus {
                status: unavailable.name().to_owned(),
                state_seq: self.durable.state_seq(&trade_id),
                trade_id,
                ..TradeStatus::default()
            })
        })
        .await
    }

    #[instrument(skip_all)]
    async fn sign_swap_tx(
        &self,
        request: Request<SwapTxSignatureRequest>,
    ) -> Result<Response<SwapTxSignatureResponse>> {
        // t_F, read before the trade changes: the Swap Tx is due from it (ADR-0002 D4). A retry
        // keeps the first, so it reads none.
        let release_tip = if request.get_ref().seller_ready_to_release {
            self.clock_tip_when(&request.get_ref().trade_id, |m| {
                !m.am_buyer() && m.released_tip().is_none() && m.pending_release_tip().is_none()
            })
            .await?
        } else {
            TipRead::Skipped
        };
        self.handle_musig_request(request, move |request, trade_model| {
            if trade_model.am_buyer() {
                return Err(error::status(Reason::IllegalState, "operation only available for seller"));
            }
            if request.seller_ready_to_release {
                let release_tip = release_tip_to_record(trade_model, release_tip)?;
                trade_model.compute_signed_swap_tx()?;
                trade_model.set_seller_ready_to_release()?;
                // Before the tip: a state that keeps the share also records no release.
                let prv_key_share = trade_model.my_private_key_share_for_peer_output()?.serialize();
                trade_model.record_release_tip(release_tip);

                Ok(SwapTxSignatureResponse { peer_output_prv_key_share: Some(prv_key_share.into()) })
            } else {
                trade_model.set_swap_tx_input_peers_partial_signature(
                    request.swap_tx_input_peers_partial_signature.try_proto_into()?)?;
                trade_model.aggregate_swap_tx_partial_signatures()?;
                trade_model.set_buyer_ready_to_release()?;

                Ok(SwapTxSignatureResponse::default())
            }
        }).await
    }

    #[instrument(skip_all)]
    async fn close_trade(
        &self,
        request: Request<CloseTradeRequest>,
    ) -> Result<Response<CloseTradeResponse>> {
        let deadline = self.wait_limit.after(Instant::now());
        refuse_supplied_swap_tx(request.get_ref())?;
        let trade_id = request.get_ref().trade_id.clone();
        let engine = self.chain_engine.clone();
        let durable = Arc::clone(&self.durable);
        let response = self.handle_musig_wallet_request_unless_exempt(request, deadline, is_sellers_keyless_forced_close, move |request, trade_model, wallet| {
            let penalty_tx_fee_rate = request.penalty_tx_fee_rate.map(u64::check_in_signed_range).transpose()?;
            // Decoded before the first change to the trade, so that a malformed request leaves
            // it as it was.
            let peer_prv_key_share = request.my_output_peers_prv_key_share.try_proto_into()?;
            let closure_type = if let Some(peer_prv_key_share) = peer_prv_key_share {
                // Trader receives the private key share from a cooperative peer, closing our trade.
                trade_model.set_peer_private_key_share_for_my_output(peer_prv_key_share)?;
                Some(ClosureType::Cooperative)
            } else if trade_model.peer_private_key_share_for_my_output().is_some() {
                // The peer's share, which an earlier close stored before it failed.
                Some(ClosureType::Cooperative)
            } else {
                None
            };
            if closure_type.is_some() {
                // A received secret is committed in a step of its own, before any transition is
                // tried, so that no later failure loses it (ADR-0004 D3, INV-0004-22).
                trade_model.aggregate_private_keys_for_my_output()?;
                durable.commit(trade_model)?;
            }
            trade_model.set_penalty_tx_fee_rate(penalty_tx_fee_rate.map(FeeRate::from_sat_per_kwu))?;
            trade_model.compute_unsigned_penalty_tx()?;
            if let Some(closure_type) = closure_type {
                trade_model.compute_signed_penalty_tx()?;
                trade_model.close_trade(closure_type, wallet)?;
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
        if let Some(swap_tx) = &response.get_ref().swap_tx {
            // The seller's forced close: the Swap Tx, queued as the trade closed, goes out now,
            // after the wallet lock is released, as publishing takes it. A retry of the close,
            // answered from the stored step, broadcasts it again.
            self.broadcast_closing_tx(trade_id, decode_own_tx(swap_tx)?)
                .await?;
        }
        Ok(response)
    }

    #[instrument(skip_all)]
    async fn publish_warning_tx(
        &self,
        request: Request<PublishWarningTxRequest>,
    ) -> Result<Response<PublishWarningTxResponse>> {
        let deadline = self.wait_limit.after(Instant::now());
        let engine = self
            .chain_engine
            .clone()
            .ok_or_else(|| error::status(Reason::IllegalState, NO_CHAIN_ENGINE))?;
        // The market inputs of the target, read before the wallet and the trade are locked.
        let estimate = self.fee_estimator.estimate(Instant::now()).await.rate();
        let relay_floor = engine.relay_floor().await;
        let trade_id = request.get_ref().trade_id.clone();
        let durable = Arc::clone(&self.durable);
        let step_engine = Arc::clone(&engine);
        let response = self
            .handle_musig_wallet_request(request, deadline, move |request, trade_model, wallet| {
                let own = trade_model.my_warning_tx()?;
                let txid = own.tx.compute_txid();
                let status = step_engine.subscribe(&request.trade_id).borrow().clone();
                if trade_model.posted_my_warning_tx() {
                    if let Some(entry) = step_engine.queued(txid) {
                        // An earlier run of this step queued the Warning Tx, but its response was
                        // not stored (a restart, or a coin lock that failed after the entry): the
                        // entry is the answer, so no second child is built from other coins.
                        let child = match entry.submission {
                            Submission::Package { child, .. } => Some(child),
                            _ => None,
                        };
                        lock_child_coins(wallet, txid, child.as_ref())?;
                        return Ok(warning_response(&own.tx, child.as_ref()));
                    }
                    // No entry: the step stopped between its commit and the queue, or the engine
                    // dropped the entry once the Warning Tx was final. Only the chain tells the
                    // two apart, and a child for a Warning Tx in a block would lock coins for
                    // nothing.
                    let Some(status) = status.as_ref() else {
                        return Err(error::status(
                            Reason::ChainBackendUnavailable,
                            "the chain engine has not synced this trade yet",
                        ));
                    };
                    if spent_by(status, txid) {
                        return Ok(warning_response(&own.tx, None));
                    }
                    check_warning_inputs_unspent(txid, status)?;
                } else {
                    check_warning_valid(trade_model.timelocks(), txid, status.as_ref())?;
                }
                let presigned = own.fee / own.tx.weight();
                let target = fees::bump_target(
                    fees::bump_policy(trade_model.network()),
                    &BumpInput {
                        presigned,
                        estimate,
                        relay_floor,
                        previous_target: None,
                        blocks_to_deadline: None,
                        blocks_since_bump: 0,
                    },
                );
                let child_request = CpfpRequest {
                    parent: &own.tx,
                    own_vout: own.anchor_vout,
                    parent_fee: own.fee,
                    target,
                    funding: CpfpFunding::WalletCoins,
                    max_package_fee: fees::bump_spend_cap(own.spent),
                    replaces: None,
                };
                // Decided before the state changes, so that a refusal leaves the trade as it was.
                let child = warning_child(presigned, target, relay_floor, || {
                    wallet.build_cpfp_child(&child_request)
                })?;
                let package_fee = child
                    .as_ref()
                    .and_then(|child| cpfp::package_fee(&child_request, child, None).ok());
                trade_model.decide_to_post_my_warning_tx()?;
                durable.commit(trade_model)?;
                let entry = OutboxEntry {
                    trade_id: request.trade_id.clone(),
                    submission: match child.clone() {
                        Some(child) => Submission::Package {
                            parent: own.tx.clone(),
                            child,
                        },
                        None => Submission::Single(own.tx.clone()),
                    },
                    parent_fee_rate: Some(presigned),
                    package_fee,
                };
                // The entry is the obligation and comes first: a coin lock that fails after it is
                // done again by the retry, which answers from the entry.
                step_engine
                    .enqueue(&entry)
                    .map_err(|e| outbox_failure(&request.trade_id, &e))?;
                lock_child_coins(wallet, txid, child.as_ref())?;
                Ok(warning_response(&own.tx, child.as_ref()))
            })
            .await?;
        // Sent after the step, as the Swap Tx of a forced close: a retry, answered from the
        // stored step, submits the queued entry again.
        let txid = decode_own_tx(&response.get_ref().warning_tx)?.compute_txid();
        if let Some(entry) = engine.queued(txid) {
            let trade_id = entry.trade_id.clone();
            let outcome = engine
                .broadcast(entry)
                .await
                .map_err(|e| outbox_failure(&trade_id, &e))?;
            if !outcome.reached_network() {
                return Err(warning_not_taken(txid, &outcome));
            }
        } else if !engine
            .subscribe(&trade_id)
            .borrow()
            .as_ref()
            .is_some_and(|status| spent_by(status, txid))
        {
            // Neither queued nor in a block: the engine dropped it as invalid, with an alert.
            return Err(DaemonError::new(
                Reason::BroadcastRejected,
                "the Warning Tx is neither queued nor in a block: see the trade's chain alerts",
            )
            .with_txid(&txid)
            .into());
        }
        Ok(response)
    }

    #[instrument(skip_all)]
    async fn bump_fee(
        &self,
        request: Request<BumpFeeRequest>,
    ) -> Result<Response<BumpFeeResponse>> {
        let deadline = self.wait_limit.after(Instant::now());
        let engine = self
            .chain_engine
            .clone()
            .ok_or_else(|| error::status(Reason::IllegalState, NO_CHAIN_ENGINE))?;
        // Read before the wallet and the trade are locked, as in `PublishWarningTx`.
        let relay_floor = engine.relay_floor().await;
        let trade_id = request.get_ref().trade_id.clone();
        let step_engine = Arc::clone(&engine);
        let response = self
            .handle_musig_wallet_request(request, deadline, move |request, trade_model, wallet| {
                let target = request_fee_rate(request.target_fee_rate, "targetFeeRate")?;
                let status = step_engine.subscribe(&request.trade_id).borrow().clone();
                let own = bumpable_tx(request.tx_kind(), trade_model, status.as_ref())?;
                let txid = own.tx.compute_txid();
                check_bump(txid, target, relay_floor, status.as_ref())?;
                let Some(entry) = step_engine.queued(txid) else {
                    return Err(DaemonError::new(
                        Reason::IllegalState,
                        "the tx is not queued: see the trade's chain alerts",
                    )
                    .with_txid(&txid)
                    .into());
                };
                let queued_child = match &entry.submission {
                    Submission::Package { child, .. } => Some(child.clone()),
                    _ => None,
                };
                if queued_child.is_none() && own.fee / own.tx.weight() >= target {
                    return Ok(bump_response(&own.tx, None));
                }
                let child_request = CpfpRequest {
                    parent: &own.tx,
                    own_vout: own.anchor_vout,
                    parent_fee: own.fee,
                    target,
                    funding: CpfpFunding::WalletCoins,
                    max_package_fee: fees::bump_spend_cap(own.spent),
                    replaces: queued_child.as_ref(),
                };
                let built = wallet.build_cpfp_child(&child_request);
                let child = match built {
                    Ok(child) => child,
                    Err(WalletErrorKind::Cpfp(CpfpError::AlreadyAtTarget)) => {
                        // A run that queued this child and then failed to lock its coins stored
                        // no step, so its retry ends here: the coins are locked now.
                        lock_child_coins(wallet, txid, queued_child.as_ref())?;
                        return Ok(bump_response(&own.tx, queued_child.as_ref()));
                    }
                    Err(WalletErrorKind::Cpfp(CpfpError::OverSpendCap { fee, cap })) => {
                        return Err(over_spend_cap(fee, cap));
                    }
                    Err(e) => return Err(ProtocolErrorKind::from(e).into()),
                };
                // The queued package's fee gives the fee of the replaced child, against which the
                // new one was priced; a package queued before that fee was kept leaves it unknown.
                let package_fee = match (&queued_child, entry.package_fee) {
                    (None, _) => cpfp::package_fee(&child_request, &child, None).ok(),
                    (Some(old), Some(old_fee)) => old_fee.checked_sub(own.fee).and_then(|fee| {
                        let replaced = cpfp::Replaced {
                            fee,
                            weight: old.weight(),
                        };
                        cpfp::package_fee(&child_request, &child, Some(replaced)).ok()
                    }),
                    (Some(_), None) => None,
                };
                let entry = OutboxEntry {
                    submission: Submission::Package {
                        parent: own.tx.clone(),
                        child: child.clone(),
                    },
                    package_fee,
                    ..entry
                };
                // As in `PublishWarningTx`: the entry first, then the locks, which a retry takes
                // again from it (the `AlreadyAtTarget` arm). The coins of a replaced child that the
                // new one does not take are released by a later sync of the chain driver, or by the
                // store's next open.
                step_engine
                    .enqueue(&entry)
                    .map_err(|e| outbox_failure(&request.trade_id, &e))?;
                lock_child_coins(wallet, txid, Some(&child))?;
                Ok(bump_response(&own.tx, Some(&child)))
            })
            .await?;
        send_bumped(&engine, &trade_id, response.into_inner())
            .await
            .map(Response::new)
    }

    #[instrument(skip_all)]
    async fn set_fee_rate_estimate(
        &self,
        request: Request<SetFeeRateEstimateRequest>,
    ) -> Result<Response<SetFeeRateEstimateResponse>> {
        handle_request(request, |request| {
            let rate = FeeRate::from_sat_per_kwu(request.sat_per_kwu);
            fees::check_fee_rate(rate).map_err(|e| {
                Status::from(
                    DaemonError::new(Reason::InvalidRequest, e.to_string()).with_field("satPerKwu"),
                )
            })?;
            let wall = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            self.fee_estimator.push(
                rate,
                Duration::from_secs(request.observed_at_unix_secs),
                wall,
                Instant::now(),
            );
            Ok(SetFeeRateEstimateResponse {})
        })
    }

    #[instrument(skip_all)]
    async fn abort_trade_setup(
        &self,
        request: Request<AbortTradeSetupRequest>,
    ) -> Result<Response<AbortTradeSetupResponse>> {
        let deadline = self.wait_limit.after(Instant::now());
        handle_request_async(request, |request| async move {
            let abort = self.setup_abort()?;
            self.trades_ready_by(deadline).await?;
            check_trade_id(&request.trade_id)?;
            let trade_id = request.trade_id;
            run_blocking(move || abort.abort(&trade_id, deadline))
                .await
                .map(Into::into)
        })
        .await
    }

    #[instrument(skip_all)]
    async fn preview_custom_payout_tx(
        &self,
        request: Request<CustomPayoutPsbtRequest>,
    ) -> Result<Response<CustomPayoutPreview>> {
        handle_request_async(request, |request| async move {
            self.trades_ready().await?;
            let trade_model = self.trade_model(&request.trade_id)?;
            let relay_floor = self.relay_floor().await;
            // Off the async workers, as a step may hold the trade during wallet work.
            run_blocking(move || {
                let (seller_amount, fee_rate) = custom_payout_values(&request)?;
                let (tx, fee, weight) = lock_trade_model(&trade_model)?
                    .preview_custom_payout(seller_amount, fee_rate)?;
                if let Some(floor) = relay_floor {
                    check_custom_payout_relay_floor(fee, weight, floor)?;
                }
                Ok(CustomPayoutPreview {
                    tx_id: tx.compute_txid().to_string(),
                    buyers_payout_amount_including_fee: output_sats(&tx, 0),
                    sellers_payout_amount_including_fee: output_sats(&tx, 1),
                    fee: fee.to_sat(),
                })
            })
            .await
        })
        .await
    }

    #[instrument(skip_all)]
    async fn sign_custom_payout_tx(
        &self,
        request: Request<CustomPayoutPsbtRequest>,
    ) -> Result<Response<CustomPayoutPsbt>> {
        self.sign_custom_payout_tx_arrived(request, Instant::now())
            .await
    }

    /// ADR-0006 D5 in three parts. The step verifies the peer's signatures, stores the signed tx
    /// and queues it; it signs nothing, so the wallet is not locked, and nothing of the peer's
    /// PSBT reaches it. The broadcast follows on every call, a replayed one included. The trade
    /// closes only once the tx reached the network or is known to it: a failed broadcast leaves
    /// it in `CustomPayoutSigned`, where the retry, or the payout's first confirmation, closes it.
    ///
    /// Before the step, the network gate of every step that sends a trade tx, and the peer's PSBT
    /// in full: the step's replay digest leaves out what the step does not use, so without this
    /// a tampered PSBT would get an earlier success within a run and a refusal after a restart.
    #[instrument(skip_all)]
    async fn custom_close_trade(
        &self,
        request: Request<CustomCloseTradeRequest>,
    ) -> Result<Response<CustomCloseTradeResponse>> {
        let trade_id = request.get_ref().trade_id.clone();
        self.trades_ready().await?;
        self.trade_wallet()?;
        // A degraded trade is refused as the step refuses it, whatever the PSBT holds.
        refuse_if_degraded(&self.durable, &trade_id)?;
        let trade_model = self.trade_model(&trade_id)?;
        let peers_psbt = request.get_ref().peers_custom_payout_psbt.clone();
        run_blocking(move || {
            let peers_psbt =
                custom_payout::parse_peer_psbt(&peers_psbt).map_err(ProtocolErrorKind::from)?;
            lock_trade_model(&trade_model)?.check_peers_custom_payout_psbt(&peers_psbt)?;
            Ok(())
        })
        .await?;
        let engine = self.chain_engine.clone();
        let durable = Arc::clone(&self.durable);
        let response = self
            .handle_musig_request(request, move |request, trade_model| {
                let peers_psbt = custom_payout::parse_peer_psbt(&request.peers_custom_payout_psbt)
                    .map_err(ProtocolErrorKind::from)?;
                let tx = trade_model.finalize_custom_payout(&peers_psbt)?;
                if let Some(engine) = &engine {
                    engine.set_custom_payout(&request.trade_id, tx.compute_txid());
                }
                // Stored before it is queued, and queued before it is sent (ADR-0005 D8): a
                // request cancelled after the step leaves a tx that the engine resubmits.
                durable.commit(trade_model)?;
                Self::queue_closing_tx(engine.as_deref(), &request.trade_id, &tx)?;
                Ok(CustomCloseTradeResponse {
                    custom_payout_tx: consensus::serialize(&tx),
                })
            })
            .await?;
        let custom_payout_tx = decode_own_tx(&response.get_ref().custom_payout_tx)?;
        self.broadcast_closing_tx(trade_id.clone(), custom_payout_tx)
            .await?;
        let trade_model = self.trade_model(&trade_id)?;
        let durable = Arc::clone(&self.durable);
        run_blocking(move || {
            let mut trade_model = lock_trade_model(&trade_model)?;
            if trade_model.close_with_custom_payout()? {
                durable.finish(&mut trade_model, Ok(()))?;
            }
            Ok(())
        })
        .await?;
        Ok(response)
    }
}

/// How long after its arrival a call may wait for the wallet, every wait before that one included
/// (for the trade store, a chain backend, a thread of the blocking pool). Then it is refused, with
/// nothing done, so that the thread it holds is free again whatever holds the wallet. Below the
/// deadline of a client's call (60 s for bisq2), so that the refusal reaches a client that waits;
/// what is left is for the transit and a step that got the wallet just before the limit. A step
/// may end after it: the limit is one of the wait, not of the call.
pub(crate) const WALLET_STEP_WAIT_LIMIT: Duration = Duration::from_secs(50);

/// [`WALLET_STEP_WAIT_LIMIT`]; a test may set its own.
#[derive(Clone, Copy)]
pub(crate) struct WaitLimit(Duration);

impl WaitLimit {
    pub(crate) fn after(self, arrived: Instant) -> WaitDeadline {
        WaitDeadline::new(arrived, self.0)
    }
}

impl Default for WaitLimit {
    fn default() -> Self {
        Self(WALLET_STEP_WAIT_LIMIT)
    }
}

/// How long after its arrival a `SignCustomPayoutTx` may make a new signature. Counted from the
/// arrival, so every wait is in it: for the relay floor, a thread of the blocking pool, the wallet
/// (whose wait ends sooner, at [`WALLET_STEP_WAIT_LIMIT`]) and the trade. A call that has not
/// signed by then never does, so a client that lost the answer learns from `GetTradeStatus` whether
/// the trade is signed, once this time and the time the call needed to arrive are over. Not below
/// the deadline of a client's call (60 s for bisq2), which starts before the arrival, so that a
/// client with that deadline is not refused by this limit while it waits.
const CUSTOM_PAYOUT_SIGN_LIMIT: Duration = Duration::from_secs(60);

/// Refuses a new custom payout signature past [`CUSTOM_PAYOUT_SIGN_LIMIT`]. Called with the trade
/// locked until the step is committed: `GetTradeStatus` takes the same lock, so a status without
/// the payout, read past the limit of a call, is not followed by the call's signature.
fn check_custom_payout_in_time(trade_id: &str, arrived: Instant) -> Result<()> {
    let age = arrived.elapsed();
    if age < CUSTOM_PAYOUT_SIGN_LIMIT {
        return Ok(());
    }
    // Nothing else logs the end of a call whose client gave up.
    warn!(
        trade_id,
        ?age,
        "A call that waited too long signs no custom payout."
    );
    Err(error::status(
        Reason::DaemonNotReady,
        "the call waited too long: it signs no custom payout",
    ))
}

/// The seller amount and fee rate of a custom payout request.
fn custom_payout_values(request: &CustomPayoutPsbtRequest) -> Result<(Amount, FeeRate)> {
    Ok((
        Amount::from_sat(
            request
                .sellers_payout_amount_excluding_fee
                .check_in_signed_range()?,
        ),
        FeeRate::from_sat_per_kwu(request.fee_rate.check_in_signed_range()?),
    ))
}

/// The value of output `index` of one of our own custom payout txs, which has two.
fn output_sats(tx: &Transaction, index: usize) -> u64 {
    tx.output.get(index).map_or(0, |o| o.value.to_sat())
}

/// Refuses a new custom payout signature unless the chain engine has seen the Deposit Tx in a
/// block and neither deposit payout spent nor the deposit conflicted (ADR-0006 D1): a signature
/// leaves for good, and over spent inputs no payout can confirm. A status the engine marked
/// stale is no evidence either way. The check reads the engine's last sync: a spend that lands
/// between it and the signature is not seen, and the signature is then useless, not unsafe, as
/// the driver answers the peer's Warning Tx as for any signed trade.
///
/// `deposit_timeout` is the trade's `TradeStatus.depositTimeout`. While it reads `RECLAIMING`
/// the daemon reclaims our deposit inputs (ADR-0005 D7), but the Deposit Tx, which the peer
/// holds, may still confirm: `DEPOSIT_RECLAIMING`, retryable. Once it reads `RECLAIMED` the
/// deposit can never confirm: `DEPOSIT_TIMED_OUT`, permanent, as `PublishDepositTx` answers. A
/// deposit input that another tx spent is `INPUTS_SPENT` whether or not the Deposit Tx is in a
/// block, as it then can never be.
pub(crate) fn check_custom_payout_inputs(
    status: Option<&TradeChainStatus>,
    deposit_timeout: &str,
) -> Result<()> {
    let not_yet = |why: &str| Err(error::status(Reason::TxNotYetValid, why));
    let Some(status) = status else {
        return not_yet("the chain engine has not synced this trade yet");
    };
    if status.alerts.iter().any(|alert| alert == STALE_ALERT) {
        return Err(error::status(
            Reason::ChainBackendUnavailable,
            "the chain source is not answering, so the payout's inputs may be spent",
        ));
    }
    match deposit_timeout {
        "" => {}
        "RECLAIMED" => {
            return Err(error::status(
                Reason::DepositTimedOut,
                "the deposit timed out: its inputs are reclaimed for good",
            ));
        }
        _ => {
            return Err(error::status(
                Reason::DepositReclaiming,
                format!(
                    "the deposit timed out ({deposit_timeout}): its inputs are being reclaimed, \
                     unless the Deposit Tx confirms first"
                ),
            ));
        }
    }
    let taken = status.spends.iter().find(|spend| {
        matches!(
            spend.watched,
            WatchedOutput::BuyerPayout | WatchedOutput::SellerPayout
        ) || spend.class == SpendClass::DepositConflicted
    });
    match taken {
        Some(spend) => Err(error::status(
            Reason::InputsSpent,
            format!(
                "a {} spend took an input of the Custom Payout Tx",
                spend_class_name(spend.class)
            ),
        )),
        None if status.deposit.block_height.is_none() => not_yet("the Deposit Tx is not confirmed"),
        None => Ok(()),
    }
}

/// Refuses a new custom payout signature, and its preview, whose fee is below what the node's
/// relay floor, which holds its mempool minimum, asks of a tx of `weight`: the node would not
/// take the tx, and a signature leaves for good (ADR-0006 D4). A node prices the virtual size
/// rounded up, so a rate just at the floor can pay a satoshi too little.
fn check_custom_payout_relay_floor(
    fee: Amount,
    weight: Weight,
    relay_floor: FeeRate,
) -> Result<()> {
    let vsize = weight.to_vbytes_ceil();
    let needed = relay_floor.fee_vb(vsize);
    if needed.is_some_and(|needed| fee >= needed) {
        return Ok(());
    }
    Err(DaemonError::new(
        Reason::FeeTooLow,
        format!(
            "the fee of {} sat is below the node's relay floor of {} sat/kwu for {vsize} vB",
            fee.to_sat(),
            relay_floor.to_sat_per_kwu()
        ),
    )
    .with_field("feeRate")
    .into())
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

/// Signs the deposit tx with the peer's signatures, has the engine, if any, watch the trade,
/// broadcasts the tx and keeps the signatures once the network accepted them. The trade model is
/// locked on the blocking pool only, since a step may hold it during wallet work.
async fn publish_deposit_tx(
    trade_wallet: Arc<dyn TradeWallet>,
    chain_engine: Option<Arc<ChainEngine>>,
    durable: Arc<DurableTrades>,
    trade_id: String,
    trade_model: Arc<Mutex<TradeModel>>,
    peers_deposit_psbt: Psbt,
) -> Result<Txid> {
    let deposit_tx = run_blocking({
        let (trade_model, peers_deposit_psbt) =
            (Arc::clone(&trade_model), peers_deposit_psbt.clone());
        let durable = Arc::clone(&durable);
        move || {
            let trade_model = lock_trade_model(&trade_model)?;
            // A model that a failed commit left ahead of the store commits now, as the deposit
            // must not go out of a trade a restart would not know.
            durable.commit(&trade_model)?;
            Ok(trade_model.signed_deposit_tx_with(peers_deposit_psbt)?)
        }
    })
    .await?;
    if let Some(engine) = &chain_engine {
        track_trade(
            Arc::clone(engine),
            Arc::clone(&trade_model),
            trade_id.clone(),
        )
        .await?;
    }
    let txid = broadcast_trade_tx(
        &*trade_wallet,
        chain_engine.as_deref(),
        &trade_id,
        &deposit_tx,
        true,
    )
    .await?;
    // Only signatures the network accepted are kept. The deposit is out, and its outbox entry
    // keeps it there, so a failure from here on must not read as a deposit that was not sent.
    run_blocking(move || {
        let mut trade_model = lock_trade_model(&trade_model)?;
        let combined = trade_model
            .combine_deposit_psbts(peers_deposit_psbt)
            .map_err(Status::from);
        durable.finish(&mut trade_model, combined)
    })
    .await
    .map_err(|e| deposit_step_failed(&trade_id, txid, &e))?;
    Ok(txid)
}

/// A `PublishDepositTx` that failed after its deposit was broadcast: the outcome is
/// `MAYBE_APPLIED` with the deposit's txid, and a retry broadcasts it again. A store failure keeps
/// its reason; any other failure is `RECORD_FAILED` (the node has the tx, the daemon's record of
/// it failed). The failure's own text goes to the log only.
fn deposit_step_failed(trade_id: &str, txid: Txid, failure: &Status) -> Status {
    error!(trade_id, %txid, error = %failure, "The deposit was broadcast, but its trade step failed.");
    let reason = match error::detail(failure).map(|detail| detail.reason()) {
        Some(reason)
            if reason != Reason::Unspecified && error::class(reason).1 == Outcome::MaybeApplied =>
        {
            reason
        }
        _ => Reason::RecordFailed,
    };
    DaemonError::new(
        reason,
        "the deposit was broadcast, but its trade step failed: retry PublishDepositTx",
    )
    .with_txid(&txid)
    .into()
}

/// The trade wallet's view of `txid`, as a stream of statuses that ends only when the client
/// drops it. Nothing is sent while the wallet doesn't know the tx.
///
/// TODO(report reorged and dropped txs): A reorg can take `num_confirmations` back to 0, and a tx
///  the wallet drops (say, evicted or replaced) just stops producing events. Clients must not read
///  silence as pending.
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
    async fn wallet_balance(
        &self,
        request: Request<WalletBalanceRequest>,
    ) -> Result<Response<WalletBalanceResponse>> {
        handle_request(request, |_request| Ok(self.wallet_service.balance().into()))
    }

    #[instrument(skip_all)]
    async fn new_address(
        &self,
        request: Request<NewAddressRequest>,
    ) -> Result<Response<NewAddressResponse>> {
        handle_request(request, |_request| {
            let address = self.wallet_service.reveal_next_address();

            Ok(NewAddressResponse {
                address: address.address.to_string(),
                derivation_path: format!("m/86'/1'/0'/0/{}", address.index),
            })
        })
    }

    #[instrument(skip_all)]
    async fn list_unspent(
        &self,
        request: Request<ListUnspentRequest>,
    ) -> Result<Response<ListUnspentResponse>> {
        handle_request(request, |_request| {
            let utxos: Vec<_> = self
                .wallet_service
                .list_unspent()
                .into_iter()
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
            let conf_events = self
                .wallet_service
                .get_tx_confidence_stream(txid)
                .map(|o| Ok(o.map(Into::into).unwrap_or_default()))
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
impl_musig_req!(PublishWarningTxRequest);
impl_musig_req!(BumpFeeRequest);

/// Refuses our Warning Tx, before any change to the trade, until the chain engine has seen the
/// Deposit Tx confirmed and the Warning Tx's lock W from its block ended (BIP68): posting it
/// decides the trade for good, as it never closes normally after, so it is not decided on a tx a
/// node would refuse as `non-BIP68-final`, or for its missing inputs. The view is the engine's last
/// sync, which can trail the node by one interval; a refusal is retryable.
fn check_warning_valid(
    timelocks: TimelockParams,
    warning_txid: Txid,
    status: Option<&TradeChainStatus>,
) -> Result<()> {
    let not_yet = |why: String| Err(error::status(Reason::TxNotYetValid, why));
    let Some(status) = status else {
        return not_yet("the chain engine has not synced this trade yet".to_owned());
    };
    let Some(deposit_height) = status.deposit.block_height else {
        return not_yet("the Deposit Tx is not confirmed".to_owned());
    };
    let first_tip = timelocks.first_warning_tip(deposit_height);
    if status.tip_height < first_tip {
        return not_yet(format!(
            "the Warning Tx is valid from tip {first_tip}, the tip is {}",
            status.tip_height
        ));
    }
    check_warning_inputs_unspent(warning_txid, status)
}

/// Refuses our Warning Tx once the engine has seen another tx spend BP or SP, or conflict the
/// Deposit Tx: the peer's Warning Tx, the Swap Tx, a Custom Payout Tx or a payout sweep. Ours can
/// then never confirm (ADR-0005 D2, retirement), and the trade would sit in its own Warning state
/// with no way back to the close the chain shows.
fn check_warning_inputs_unspent(warning_txid: Txid, status: &TradeChainStatus) -> Result<()> {
    let competing = status.spends.iter().find(|spend| {
        spend.txid != warning_txid
            && (matches!(
                spend.watched,
                WatchedOutput::BuyerPayout | WatchedOutput::SellerPayout
            ) || spend.class == SpendClass::DepositConflicted)
    });
    match competing {
        Some(spend) => Err(error::status(
            Reason::InputsSpent,
            format!(
                "a {} spend took an input of the Warning Tx, which can never confirm",
                spend_class_name(spend.class)
            ),
        )),
        None => Ok(()),
    }
}

/// Refuses a bump of our posted tx `txid` that no node would take, before any change: a tx in a
/// block, one whose inputs another tx spent (as `PublishWarningTx` refuses it), and a target below
/// the node's relay floor, which holds its mempool minimum. Without a chain status or a floor,
/// the broadcast tells.
fn check_bump(
    txid: Txid,
    target: FeeRate,
    relay_floor: Option<FeeRate>,
    status: Option<&TradeChainStatus>,
) -> Result<()> {
    if let Some(status) = status {
        check_unspent(txid, status)?;
    }
    if let Some(floor) = relay_floor.filter(|floor| target < *floor) {
        return Err(DaemonError::new(
            Reason::FeeTooLow,
            format!(
                "the target is below the node's relay floor of {} sat/kwu",
                floor.to_sat_per_kwu()
            ),
        )
        .with_field("targetFeeRate")
        .into());
    }
    Ok(())
}

/// Refuses a bump of `txid` once it is in a block or another tx spent its inputs.
fn check_unspent(txid: Txid, status: &TradeChainStatus) -> Result<()> {
    if spent_by(status, txid) {
        return Err(DaemonError::new(
            Reason::TxAlreadyConfirmed,
            "the tx is in a block: nothing to bump",
        )
        .with_txid(&txid)
        .into());
    }
    check_warning_inputs_unspent(txid, status)
}

/// Whether the engine has seen `txid` spend one of the trade's watched outputs.
fn spent_by(status: &TradeChainStatus, txid: Txid) -> bool {
    status.spends.iter().any(|spend| spend.txid == txid)
}

/// The child our Warning Tx goes out with, if any, decided before the trade changes
/// (ADR-0003 D4 (b)). None when the Warning Tx pays the target. A child that the wallet cannot fund
/// or that would pass the spend cap leaves the Warning Tx alone if it pays the relay floor, as a
/// node then takes it (ADR-0003 D4 (f)); a client's `BumpFee` attaches one later.
/// Without a relay floor nothing tells whether the Warning Tx alone would be taken, so it is
/// refused, retryably, rather than decided on a guess.
fn warning_child(
    presigned: FeeRate,
    target: FeeRate,
    relay_floor: Option<FeeRate>,
    build_child: impl FnOnce() -> wallet::error::Result<Transaction>,
) -> Result<Option<Transaction>> {
    let Some(relay_floor) = relay_floor else {
        return Err(error::status(
            Reason::ChainBackendUnavailable,
            "the node gave no relay floor for the Warning Tx",
        ));
    };
    if presigned >= target {
        return Ok(None);
    }
    match build_child() {
        Ok(child) => Ok(Some(child)),
        Err(WalletErrorKind::Cpfp(
            e @ (CpfpError::Unfunded { .. } | CpfpError::OverSpendCap { .. }),
        )) if presigned >= relay_floor => {
            warn!(%presigned, %target, error = %e, "No child for the Warning Tx: it goes out alone.");
            Ok(None)
        }
        Err(e) => Err(ProtocolErrorKind::from(e).into()),
    }
}

/// Sends the queued package of a bumped tx after the step, as `PublishWarningTx` does: a retry,
/// answered from the stored step, submits the queued entry again, and is answered with it, as
/// the queue, not the step, holds the child that goes out: a replay of an earlier, lower target
/// gets the child of a later one. A node that refuses a new child may hold the parent with the
/// child it replaces, so the parent going in alone is no bump: the answer is then
/// `BROADCAST_FAILED` with the child's txid. A bump whose child the engine dropped as invalid,
/// leaving the tx queued alone, is never answered as a success: `ILLEGAL_STATE` with that child's
/// txid. A tx no longer queued is answered from the step once it is in a block, which is why the
/// engine let it go; otherwise the engine gave up on it, and the answer is `ILLEGAL_STATE`.
async fn send_bumped(
    engine: &ChainEngine,
    trade_id: &str,
    stored: BumpFeeResponse,
) -> Result<BumpFeeResponse> {
    let parent = decode_own_tx(&stored.parent_tx)?;
    let txid = parent.compute_txid();
    let Some(entry) = engine.queued(txid) else {
        let in_block = engine
            .subscribe(trade_id)
            .borrow()
            .as_ref()
            .is_some_and(|status| spent_by(status, txid));
        if in_block {
            return Ok(stored);
        }
        return Err(DaemonError::new(
            Reason::IllegalState,
            "the tx is no longer queued: see the trade's chain alerts",
        )
        .with_txid(&txid)
        .into());
    };
    let child = match &entry.submission {
        Submission::Package { child, .. } => Some(child.clone()),
        _ => None,
    };
    if let (None, Some(stored_child)) = (&child, &stored.cpfp_child_tx) {
        return Err(child_dropped(decode_own_tx(stored_child)?.compute_txid()));
    }
    let child_txid = child.as_ref().map_or(txid, Transaction::compute_txid);
    let Submitted {
        outcome,
        child_refused,
    } = engine
        .broadcast_detailed(entry)
        .await
        .map_err(|e| outbox_failure(trade_id, &e))?;
    let child_kept = engine
        .queued(txid)
        .is_some_and(|entry| matches!(entry.submission, Submission::Package { .. }));
    if child.is_some() && !child_kept {
        return Err(child_dropped(child_txid));
    }
    let (refusal, not_in) = match child_refused {
        Some(refusal) => (refusal, child_txid),
        None if outcome.reached_network() => return Ok(bump_response(&parent, child.as_ref())),
        None => (outcome, txid),
    };
    Err(DaemonError::new(
        Reason::BroadcastFailed,
        format!(
            "the bumped package was not taken ({refusal:?}); it stays queued: retry BumpFee, at a \
             higher target if the node asks more of a replacement"
        ),
    )
    .with_txid(&not_in)
    .into())
}

/// The answer to a bump whose child the engine dropped as invalid: the same request cannot bring
/// it back.
fn child_dropped(child_txid: Txid) -> Status {
    DaemonError::new(
        Reason::IllegalState,
        "the child of this bump was refused as invalid and dropped, and the tx stays queued alone: \
         see the trade's chain alerts",
    )
    .with_txid(&child_txid)
    .into()
}

/// Our posted tx of `kind`, whose anchor `BumpFee` spends.
fn bumpable_tx(
    kind: TxKind,
    trade_model: &TradeModel,
    status: Option<&TradeChainStatus>,
) -> Result<OwnWarningTx> {
    match kind {
        TxKind::Warning if trade_model.posted_my_warning_tx() => Ok(trade_model.my_warning_tx()?),
        TxKind::Warning => {
            // The chain driver moves a trade on once a spend of the deposit confirms, such as the
            // peer's Warning Tx, or ours and then our claim: the chain tells why nothing is
            // bumped then, posted or not.
            if let (Some(status), Ok(own)) = (status, trade_model.my_warning_tx()) {
                check_unspent(own.tx.compute_txid(), status)?;
            }
            Err(error::status(
                Reason::IllegalState,
                "our Warning Tx is not posted: PublishWarningTx first",
            ))
        }
        // TODO(ADR-0003 D4 (h)): a manual bump of the Redirect Tx, past the spend cap. The chain
        // driver sends it with a child from the trade's reserve or else wallet coins, and replaces
        // that child as the target grows (D4 (d)); a client bump would need the competing-spend
        // check of the Redirect Tx's own input, as `check_warning_inputs_unspent` knows the
        // Warning Tx's only, and must not race the driver's replacement. Not done yet.
        TxKind::Redirect => Err(error::status(
            Reason::IllegalState,
            "BumpFee bumps no Redirect Tx: the chain driver sends it, with a child from its \
             reserve or wallet coins that it replaces as the target grows",
        )),
        TxKind::Unspecified => Err(DaemonError::new(
            Reason::InvalidRequest,
            "request.txKind is unspecified",
        )
        .with_field("txKind")
        .into()),
    }
}

/// A bump past the spend cap: the cap is fixed by what the tx spends and the target by the
/// request, so the same request fails again whatever the market does, unlike the
/// `FEES_TOO_HIGH` of `PublishWarningTx`, whose target follows the market. A lower target is the
/// remedy (ADR-0009 D3).
fn over_spend_cap(fee: Amount, cap: Amount) -> Status {
    DaemonError::new(
        Reason::InvalidRequest,
        format!(
            "the package would pay {} sat in fees, above its spend cap of {} sat: a lower target \
             is needed",
            fee.to_sat(),
            cap.to_sat()
        ),
    )
    .with_field("targetFeeRate")
    .into()
}

fn bump_response(parent: &Transaction, child: Option<&Transaction>) -> BumpFeeResponse {
    BumpFeeResponse {
        parent_tx: consensus::serialize(parent),
        cpfp_child_tx: child.map(consensus::serialize),
    }
}

/// Keeps the coins that the child of our Warning Tx spends besides the anchor from a later trade
/// or send while the child is unconfirmed. Locking a coin again changes nothing. The chain
/// driver releases them once the child's entry leaves the outbox.
fn lock_child_coins(
    wallet: &mut dyn ProtocolWalletApi,
    warning_txid: Txid,
    child: Option<&Transaction>,
) -> Result<()> {
    for input in child
        .into_iter()
        .flat_map(|child| &child.input)
        .filter(|input| input.previous_output.txid != warning_txid)
    {
        wallet
            .lock_utxo(input.previous_output)
            .map_err(ProtocolErrorKind::from)?;
    }
    Ok(())
}

fn warning_response(
    warning_tx: &Transaction,
    child: Option<&Transaction>,
) -> PublishWarningTxResponse {
    PublishWarningTxResponse {
        warning_tx: consensus::serialize(warning_tx),
        cpfp_child_tx: child.map(consensus::serialize),
    }
}

/// A Warning Tx the backend did not take, after the step moved the trade to its own Warning
/// state and queued the tx: the step applied, so the reason is [`Reason::BroadcastFailed`] (maybe
/// applied) whatever the backend said, never one that tells a client nothing changed. The tx
/// stays queued and the engine submits it again at every block, so the trade's chain status says
/// when it is in.
fn warning_not_taken(txid: Txid, outcome: &chain::observe::BroadcastOutcome) -> Status {
    DaemonError::new(
        Reason::BroadcastFailed,
        format!(
            "the Warning Tx was not taken ({outcome:?}); the trade is in its own Warning state and \
             the tx stays queued: retry PublishWarningTx"
        ),
    )
    .with_txid(&txid)
    .into()
}

/// The status of a required request field that is absent.
fn missing_field(field: &str) -> Status {
    DaemonError::new(Reason::InvalidRequest, format!("missing request.{field}"))
        .with_field(field)
        .into()
}

fn handle_request<Req, Res, F>(request: Request<Req>, handler: F) -> Result<Response<Res>>
where
    Req: Serialize,
    Res: Serialize,
    F: FnOnce(Req) -> Result<Res>,
{
    let message = LazyJson(request.get_ref());
    debug!(%message, "Got a request.");

    let response = handler(request.into_inner())
        .map_err(error::with_detail)
        .inspect_err(|e| error!(code = ?e.code(), "Error response: {}", e.message()))?;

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
        .map_err(error::with_detail)
        .inspect_err(|e| error!(code = ?e.code(), "Error response: {}", e.message()))?;

    let message = LazyJson(&response);
    trace!(%message, "Sending response.");
    Ok(Response::new(response))
}

#[cfg(test)]
mod tests {
    use bdk_wallet::bitcoin::absolute::LockTime;
    use bdk_wallet::bitcoin::hashes::sha256;
    use bdk_wallet::bitcoin::transaction::Version;
    use bdk_wallet::bitcoin::{BlockHash, Transaction};
    use bdk_wallet::chain::{BlockId, ConfirmationBlockTime};

    use super::*;
    use crate::bmp_wallet_service::{BroadcastFailed, RecordFailed};
    use crate::chain_engine::{MemoryOutbox, Outbox as _, TradeOracle};
    use crate::pb::musigrpc::musig_server::Musig as _;
    use crate::protocol::Role;
    use crate::trade_wallet::TradeWalletGuard;
    use crate::wallet::WalletTx;

    /// The bound of each test that starts a node ([`testenv::procs::Watchdog::for_test`]).
    const NODE_TEST_BOUND: Duration = Duration::from_secs(600);

    impl MusigImpl {
        /// Ends the waits of the calls for the wallet after `limit`.
        #[must_use]
        pub(crate) const fn with_wait_limit(mut self, limit: Duration) -> Self {
            self.wait_limit = WaitLimit(limit);
            self
        }

        async fn broadcast_trade_tx(
            &self,
            trade_id: &str,
            tx: &Transaction,
            forget_if_refused: bool,
        ) -> Result<Txid> {
            broadcast_trade_tx(
                &**self.trade_wallet()?,
                self.chain_engine.as_deref(),
                trade_id,
                tx,
                forget_if_refused,
            )
            .await
        }
    }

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
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        let detail = error::detail(&status).expect("a detail");
        assert_eq!(detail.reason(), Reason::TradeQuarantined);
        assert_eq!(detail.cause.as_deref(), Some("lock poisoned"));
    }

    /// A panic in a step answers the call instead of dropping the connection.
    #[tokio::test]
    async fn a_panicking_step_is_an_internal_error_of_unknown_outcome() {
        let status = run_blocking::<()>(|| panic!("a bug in a step"))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::Internal);
        let detail = error::detail(&status).expect("a detail");
        assert_eq!(detail.reason(), Reason::InternalError);
        assert_eq!(detail.outcome(), Outcome::MaybeApplied);
        assert_eq!(detail.cause.as_deref(), Some("panic"));
        assert!(
            !status.message().contains("a bug"),
            "no panic text in the reply"
        );
    }

    /// INV-0009-11: a step whose client goes away runs to its end, so that a retry finds it
    /// completed.
    #[tokio::test]
    async fn a_step_runs_to_its_end_when_its_call_is_cancelled() {
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let call = tokio::spawn(run_blocking(move || {
            started_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            done_tx.send(()).unwrap();
            Ok(())
        }));
        // Awaited, not blocked on: the test runtime has one thread, which must poll `call`.
        started_rx.await.unwrap();
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        release_tx.send(()).unwrap();
        done_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the step completed after its call was cancelled");
    }

    fn trade(musig: &MusigImpl, trade_id: &str) {
        assert!(musig.trade_models.add_trade_model(TradeModel::new(
            trade_id.to_owned(),
            Role::SellerAsMaker,
            Network::Regtest,
        )));
    }

    fn release_request(trade_id: &str) -> Request<PartialSignaturesRequest> {
        Request::new(PartialSignaturesRequest {
            trade_id: trade_id.to_owned(),
            buyer_ready_to_release: true,
            ..PartialSignaturesRequest::default()
        })
    }

    fn signatures(byte: u8) -> PartialSignaturesMessage {
        PartialSignaturesMessage {
            peers_claim_tx_input_partial_signature: vec![byte; 32],
            ..PartialSignaturesMessage::default()
        }
    }

    fn reason(status: &Status) -> Option<Reason> {
        error::detail(status).map(|d| d.reason())
    }

    /// INV-0009-36 through a real step: a panicking handler answers `INTERNAL_ERROR`, its
    /// trade answers `TRADE_QUARANTINED` from then on, and the other trades go on.
    #[tokio::test]
    async fn a_panicking_handler_quarantines_its_trade_only() {
        let musig = MusigImpl::default();
        trade(&musig, "t");
        trade(&musig, "u");
        let status = musig
            .handle_musig_request(
                release_request("t"),
                |_, _| -> Result<PartialSignaturesMessage> { panic!("a bug in a handler") },
            )
            .await
            .unwrap_err();
        assert_eq!(reason(&status), Some(Reason::InternalError));
        let status = musig
            .handle_musig_request(release_request("t"), |_, _| Ok(signatures(1)))
            .await
            .unwrap_err();
        assert_eq!(reason(&status), Some(Reason::TradeQuarantined));
        let other = musig
            .handle_musig_request(release_request("u"), |_, _| Ok(signatures(2)))
            .await
            .unwrap();
        assert_eq!(other.into_inner(), signatures(2));
    }

    /// INV-0009-11 through a real step: a call cancelled while its step runs leaves the step to
    /// complete, and the retry gets the stored response without running the step again.
    #[tokio::test]
    async fn a_cancelled_call_completes_its_step_and_its_retry_replays_it() {
        let musig = Arc::new(MusigImpl::default());
        trade(&musig, "t");
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let call = tokio::spawn({
            let musig = Arc::clone(&musig);
            async move {
                musig
                    .handle_musig_request(release_request("t"), move |_, _| {
                        started_tx.send(()).unwrap();
                        release_rx.recv().unwrap();
                        Ok(signatures(7))
                    })
                    .await
                    .map(drop)
            }
        });
        started_rx.await.unwrap();
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        release_tx.send(()).unwrap();

        // The retry waits for the trade until the step has completed, then replays it.
        let replayed = musig
            .handle_musig_request(
                release_request("t"),
                |_, _| -> Result<PartialSignaturesMessage> { panic!("a completed step runs once") },
            )
            .await
            .unwrap();
        assert_eq!(replayed.into_inner(), signatures(7));
    }

    /// A trade wallet that a sync holds for ever.
    struct HeldWallet;

    #[tonic::async_trait]
    impl TradeWallet for HeldWallet {
        async fn lock(&self) -> anyhow::Result<TradeWalletGuard<'_>> {
            future::pending().await
        }

        fn network(&self) -> Network {
            Network::Regtest
        }

        fn tip_height(&self) -> Option<u32> {
            None
        }

        async fn publish(&self, _tx: &Transaction) -> anyhow::Result<Txid> {
            anyhow::bail!("nothing is published in this test")
        }

        fn tx_confidence_stream(&self, _txid: Txid) -> BoxStream<'static, Option<TxConfidence>> {
            stream::empty().boxed()
        }
    }

    /// A completed wallet step is answered without the wallet, which a sync may hold for long,
    /// and so is a conflicting retry of it.
    #[tokio::test]
    async fn a_completed_wallet_step_is_replayed_without_waiting_for_the_wallet() {
        let musig = MusigImpl::with_trade_wallet(Arc::new(HeldWallet));
        trade(&musig, "t");
        let request = || NonceSharesRequest {
            trade_id: "t".to_owned(),
            trade_amount: 1,
            ..NonceSharesRequest::default()
        };
        let stored = NonceSharesMessage {
            warning_tx_fee_bump_address: "stored".to_owned(),
            ..NonceSharesMessage::default()
        };
        musig.steps.record("t", request().step(), &stored);

        let never = |_: NonceSharesRequest,
                     _: &mut TradeModel,
                     _: &mut dyn ProtocolWalletApi|
         -> Result<NonceSharesMessage> { panic!("a completed step runs once") };
        let within = Duration::from_secs(10);
        let deadline = musig.wait_limit.after(Instant::now());
        let replayed = tokio::time::timeout(
            within,
            musig.handle_musig_wallet_request(Request::new(request()), deadline, never),
        )
        .await
        .expect("no wait for the wallet")
        .unwrap();
        assert_eq!(replayed.into_inner(), stored);

        let conflicting = NonceSharesRequest {
            trade_amount: 2,
            ..request()
        };
        let status = tokio::time::timeout(
            within,
            musig.handle_musig_wallet_request(Request::new(conflicting), deadline, never),
        )
        .await
        .expect("no wait for the wallet")
        .unwrap_err();
        assert_eq!(reason(&status), Some(Reason::ConflictingReplay));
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
                steps: Arc::default(),
                trade_wallet: Some(Arc::new(QueuedFirst(Arc::clone(&engine)))),
                chain_engine: Some(Arc::clone(&engine)),
                durable: Arc::default(),
                fee_estimator: Arc::default(),
                setup_starts: Arc::default(),
                wait_limit: WaitLimit::default(),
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
        // INV-0005-11: a tx that may be on the network stays queued for resubmission, with the
        // txid of the error, and a RecordFailed one is the crash window after the submission:
        // the node took it, and the entry is all that remains of it.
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
                        source: WalletErrorKind::TransactionNotFound(txid),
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
                steps: Arc::default(),
                trade_wallet: Some(Arc::new(FailingPublish(error))),
                chain_engine: Some(Arc::clone(&engine)),
                durable: Arc::default(),
                fee_estimator: Arc::default(),
                setup_starts: Arc::default(),
                wait_limit: WaitLimit::default(),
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
                let status = published.as_ref().expect_err("refused or failed");
                let trailer = status.metadata().get("x-broadcast-failed-txid");
                assert_eq!(
                    trailer.and_then(|t| t.to_str().ok()),
                    Some(tx.compute_txid().to_string().as_str()),
                    "{status:?}"
                );
                let queued = engine.queued(tx.compute_txid());
                assert_eq!(
                    queued.is_some(),
                    stays_queued || !forget_if_refused,
                    "{published:?}"
                );
                if let Some(entry) = queued {
                    assert_eq!(entry.submission, Submission::Single(tx.clone()));
                    assert_eq!(entry.trade_id, "trade");
                }
                engine.forget(tx.compute_txid());
            }
        }
    }

    #[tokio::test]
    async fn a_deposit_dropped_as_invalid_is_queued_again_by_its_publish_with_the_version_sent() {
        // INV-0005-11, the witness window of ADR-0005 D8: the outbox kept version A of the
        // deposit while the node took version B, the same txid with other witnesses, and the
        // daemon stopped before the requeue. Once B left the mempool, A was refused as invalid
        // and dropped (the engine test
        // `a_queued_version_whose_twin_the_node_took_goes_on_as_sent_until_it_is_invalid`). The
        // client's PublishDepositTx with B, repeated, queues B and publishes it.
        use chain::observe::BroadcastOutcome;

        let witness = |byte: u8| bdk_wallet::bitcoin::Witness::from_slice(&[[byte; 64]]);
        let version = |byte: u8| Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![bdk_wallet::bitcoin::TxIn {
                witness: witness(byte),
                ..bdk_wallet::bitcoin::TxIn::default()
            }],
            output: vec![],
        };
        let (a, b) = (version(1), version(2));
        assert_eq!(a.compute_txid(), b.compute_txid(), "twins");
        let chain = Arc::new(chain::mock::MockChain::new());
        let engine = Arc::new(ChainEngine::new(
            Arc::clone(&chain) as _,
            Arc::clone(&chain) as _,
            Arc::new(MemoryOutbox::default()),
            0,
        ));
        let entry = |tx: &Transaction| OutboxEntry {
            trade_id: "trade".to_owned(),
            submission: Submission::Single(tx.clone()),
            parent_fee_rate: None,
            package_fee: None,
        };
        engine.enqueue(&entry(&a)).unwrap();
        chain.script_outcome(Some(BroadcastOutcome::Invalid("bad witness".to_owned())));
        engine.sync(&NoSwapTx).await.unwrap();
        chain.script_outcome(None);
        assert!(!engine.is_queued(a.compute_txid()), "A dropped as invalid");

        let musig = MusigImpl {
            trade_models: Arc::default(),
            steps: Arc::default(),
            trade_wallet: Some(Arc::new(QueuedFirst(Arc::clone(&engine)))),
            chain_engine: Some(Arc::clone(&engine)),
            durable: Arc::default(),
            fee_estimator: Arc::default(),
            setup_starts: Arc::default(),
            wait_limit: WaitLimit::default(),
        };
        let published = musig.broadcast_trade_tx("trade", &b, true).await;
        assert_eq!(published.ok(), Some(b.compute_txid()));
        assert_eq!(
            engine.queued(b.compute_txid()),
            Some(entry(&b)),
            "B is queued"
        );
    }

    #[tokio::test]
    async fn a_close_with_a_supplied_swap_tx_is_refused_and_changes_nothing() {
        // Refused in every build, with or without a peer share next to it, before the
        // trade is looked up, so that the request leaves the trade and the step store as they
        // were. A present but empty Swap Tx is refused too: served as a close without it, it
        // would be the dropped field that the refusal exists to prevent.
        let trade = crate::protocol::trade_tests::Trade::set_up(true).unwrap();
        let seller = trade.seller.model;
        let trade_id = seller.trade_id().to_owned();
        let state = seller.state();
        let trade_models = Arc::new(TradeModelMemoryStore::default());
        assert!(trade_models.add_trade_model(seller));
        let musig = MusigImpl {
            trade_models: Arc::clone(&trade_models),
            ..MusigImpl::default()
        };
        for share in [None, Some(vec![1; 32])] {
            for id in [trade_id.as_str(), "unknown"] {
                for swap_tx in [vec![2; 10], vec![]] {
                    let refused = musig
                        .close_trade(Request::new(CloseTradeRequest {
                            trade_id: id.to_owned(),
                            my_output_peers_prv_key_share: share.clone(),
                            swap_tx: Some(swap_tx),
                            penalty_tx_fee_rate: None,
                        }))
                        .await
                        .expect_err("refused");
                    assert_eq!(refused.code(), tonic::Code::InvalidArgument, "{refused}");
                    assert_eq!(reason_of(&refused), Reason::InvalidRequest, "{refused}");
                }
            }
        }
        assert_eq!(trade_state(&musig, &trade_id), state, "unchanged");
        let without = CloseTradeRequest {
            trade_id: trade_id.clone(),
            my_output_peers_prv_key_share: None,
            swap_tx: None,
            penalty_tx_fee_rate: None,
        };
        let stored = musig
            .steps
            .lookup::<CloseTradeResponse>(&trade_id, StepRequest::step(&without));
        assert!(matches!(stored, Ok(Replay::New)), "no step was stored");
    }

    #[tokio::test]
    async fn the_chain_status_needs_a_chain_engine() {
        let musig = MusigImpl {
            trade_models: Arc::default(),
            steps: Arc::default(),
            trade_wallet: None,
            chain_engine: None,
            durable: Arc::default(),
            fee_estimator: Arc::default(),
            setup_starts: Arc::default(),
            wait_limit: WaitLimit::default(),
        };
        let request = Request::new(SubscribeTradeChainStatusRequest {
            trade_id: "trade".to_owned(),
        });
        let Err(status) = musig.subscribe_trade_chain_status(request).await else {
            panic!("no stream without an engine");
        };
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        // Compact block filters are the regtest default, so the text names both
        // ways to get an engine.
        for way in ["--chain-watch", "--wallet-peer"] {
            assert!(status.message().contains(way), "{}", status.message());
        }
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
            steps: Arc::default(),
            trade_wallet: Some(Arc::new(FailingPublish(|_| anyhow::anyhow!("unused")))),
            chain_engine: Some(Arc::new(ChainEngine::new(
                Arc::new(NoChain),
                Arc::new(chain::mock::MockChain::new()),
                Arc::new(MemoryOutbox::default()),
                0,
            ))),
            durable: Arc::default(),
            fee_estimator: Arc::default(),
            setup_starts: Arc::default(),
            wait_limit: WaitLimit::default(),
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

    #[tokio::test(flavor = "multi_thread")]
    async fn a_retried_release_needs_no_chain_tip_but_a_first_one_does() {
        // t_F is write-once, so a seller retrying F while the chain backend has no tip still
        // gets its key share; a first release reads the tip before the trade changes.
        let trade = crate::protocol::trade_tests::trade_with_signed_swap_tx().unwrap();
        let mut seller = trade.seller.model;
        let trade_id = seller.trade_id().to_owned();
        let musig = MusigImpl {
            trade_models: Arc::default(),
            steps: Arc::default(),
            trade_wallet: None,
            chain_engine: Some(Arc::new(ChainEngine::new(
                Arc::new(NoChain),
                Arc::new(chain::mock::MockChain::new()),
                Arc::new(MemoryOutbox::default()),
                0,
            ))),
            durable: Arc::default(),
            fee_estimator: Arc::default(),
            setup_starts: Arc::default(),
            wait_limit: WaitLimit::default(),
        };
        let release = || {
            Request::new(SwapTxSignatureRequest {
                trade_id: trade_id.clone(),
                seller_ready_to_release: true,
                ..SwapTxSignatureRequest::default()
            })
        };
        let first = TradeModel::new(trade_id.clone(), Role::SellerAsMaker, Network::Regtest);
        assert!(musig.trade_models.add_trade_model(first));
        let err = musig
            .sign_swap_tx(release())
            .await
            .expect_err("no tip, no first release");
        assert_eq!(err.code(), tonic::Code::Unavailable, "{err}");
        seller.set_seller_ready_to_release().unwrap();
        seller.record_release_tip(7);
        let musig = MusigImpl {
            trade_models: Arc::default(),
            ..musig
        };
        assert!(musig.trade_models.add_trade_model(seller));
        let response = musig.sign_swap_tx(release()).await.expect("a retry");
        assert!(response.get_ref().peer_output_prv_key_share.is_some());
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
            steps: Arc::default(),
            trade_wallet: None,
            chain_engine: Some(Arc::clone(&engine)),
            durable: Arc::default(),
            fee_estimator: Arc::default(),
            setup_starts: Arc::default(),
            wait_limit: WaitLimit::default(),
        };
        let request = Request::new(SubscribeTradeChainStatusRequest {
            trade_id: trade_id.clone(),
        });
        musig.subscribe_trade_chain_status(request).await.unwrap();
        let driver = ChainDriver {
            engine: Arc::clone(&engine),
            trade_models,
            trade_wallet: None,
            durable: Arc::default(),
            fee_estimator: Arc::default(),
            memory: crate::chain_driver::DriverMemory::default(),
        };
        driver.sync_once().await.unwrap();
        let status = engine.subscribe(&trade_id).borrow().clone().unwrap();
        assert_eq!(status.deposit.confirmations, 11);
    }

    /// A [`TradeOracle`] for trades with no Swap Tx on chain.
    struct NoSwapTx;

    impl TradeOracle for NoSwapTx {
        fn holds_seller_payout_key(&self, _: &str) -> bool {
            false
        }

        fn reveals_sellers_share(&self, _: &str, _: &Transaction) -> bool {
            false
        }
    }

    #[tokio::test]
    async fn publish_deposit_tx_is_refused_only_past_the_deadline_with_the_deposit_in_no_block() {
        // ADR-0005 D7: DEPOSIT_TIMED_OUT needs the engine's view of the
        // Deposit Tx in no block, not the deadline alone, so a retried PublishDepositTx of a
        // deposit in a block goes on succeeding, here with the clock still set as no chain
        // driver ran. Nothing is refused before the deadline, before the first sync, or without
        // an engine, which reclaims nothing.
        let trade = crate::protocol::trade_tests::Trade::set_up(false).unwrap();
        let (buyer, mut seller) = (trade.buyer.model, trade.seller.model);
        let deposit_tx = buyer
            .signed_deposit_tx_with(seller.deposit_psbt().unwrap().clone())
            .unwrap();
        let trade_id = seller.trade_id().to_owned();
        let chain = Arc::new(chain::mock::MockChain::new());
        let start = chain.tip().height;
        let engine = Arc::new(ChainEngine::new(
            Arc::clone(&chain) as _,
            Arc::clone(&chain) as _,
            Arc::new(MemoryOutbox::default()),
            start,
        ));
        seller.set_deposit_clock_for_test(Some(start));
        engine.track(&trade_id, seller.tracked_trade(start).unwrap());
        let trade_models = Arc::new(TradeModelMemoryStore::default());
        assert!(trade_models.add_trade_model(seller));
        let musig = |engine: Option<Arc<ChainEngine>>| MusigImpl {
            trade_models: Arc::clone(&trade_models),
            steps: Arc::default(),
            trade_wallet: None,
            chain_engine: engine,
            durable: Arc::default(),
            fee_estimator: Arc::default(),
            setup_starts: Arc::default(),
            wait_limit: WaitLimit::default(),
        };
        let with_engine = musig(Some(Arc::clone(&engine)));
        let without_engine = musig(None);
        assert!(
            with_engine
                .refuse_if_deposit_timed_out(&trade_id)
                .await
                .is_ok(),
            "no view before the first sync"
        );
        engine.sync(&NoSwapTx).await.unwrap();
        chain.mine_blocks(2);
        engine.sync(&NoSwapTx).await.unwrap();
        assert!(
            with_engine
                .refuse_if_deposit_timed_out(&trade_id)
                .await
                .is_ok(),
            "a block before the deadline"
        );
        chain.mine();
        engine.sync(&NoSwapTx).await.unwrap();
        assert_eq!(chain.tip().height, start + 3, "the deadline");
        let refused = with_engine
            .refuse_if_deposit_timed_out(&trade_id)
            .await
            .unwrap_err();
        assert_eq!(reason(&refused), Some(Reason::DepositTimedOut), "{refused}");
        assert!(
            without_engine
                .refuse_if_deposit_timed_out(&trade_id)
                .await
                .is_ok()
        );
        chain.mine_with(vec![deposit_tx]);
        engine.sync(&NoSwapTx).await.unwrap();
        assert!(
            with_engine
                .refuse_if_deposit_timed_out(&trade_id)
                .await
                .is_ok(),
            "a deposit in a block"
        );
    }

    #[tokio::test]
    async fn warning_obligations_ended_is_read_from_the_snapshot_of_a_live_trade_only() {
        // False without an engine, before the first snapshot and for a setup or
        // degraded trade; true for a live trade whose snapshot holds a final terminal spend,
        // here the buyer's key-path sweep of BP in the seller's view.
        let trade = crate::protocol::trade_tests::Trade::set_up(false).unwrap();
        let (buyer, seller) = (trade.buyer.model, trade.seller.model);
        let deposit_tx = buyer
            .signed_deposit_tx_with(seller.deposit_psbt().unwrap().clone())
            .unwrap();
        let trade_id = seller.trade_id().to_owned();
        let chain = Arc::new(chain::mock::MockChain::new());
        let engine = Arc::new(ChainEngine::new(
            Arc::clone(&chain) as _,
            Arc::clone(&chain) as _,
            Arc::new(MemoryOutbox::default()),
            chain.tip().height,
        ));
        let tracked = seller.tracked_trade(chain.tip().height).unwrap();
        engine.track(&trade_id, tracked.clone());
        let trade_models = Arc::new(TradeModelMemoryStore::default());
        assert!(trade_models.add_trade_model(seller));
        let store = tempfile::tempdir().unwrap();
        let musig = |engine: Option<&Arc<ChainEngine>>, durable: Arc<DurableTrades>| MusigImpl {
            trade_models: Arc::clone(&trade_models),
            steps: Arc::default(),
            trade_wallet: None,
            chain_engine: engine.cloned(),
            durable,
            fee_estimator: Arc::default(),
            setup_starts: Arc::default(),
            wait_limit: WaitLimit::default(),
        };
        let ended = |musig: MusigImpl| {
            let trade_id = trade_id.clone();
            async move {
                let status = musig
                    .get_trade_status(Request::new(GetTradeStatusRequest { trade_id }))
                    .await
                    .unwrap()
                    .into_inner();
                (status.status, status.warning_obligations_ended)
            }
        };
        let live = || ("live".to_owned(), true);
        assert_eq!(
            ended(musig(Some(&engine), Arc::default())).await,
            ("live".to_owned(), false),
            "no snapshot before the first sync"
        );

        let sweep = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![bdk_wallet::bitcoin::TxIn {
                previous_output: tracked.buyer_payout,
                witness: bdk_wallet::bitcoin::Witness::from_slice(&[[7u8; 64]]),
                ..bdk_wallet::bitcoin::TxIn::default()
            }],
            output: vec![],
        };
        chain.mine_with(vec![deposit_tx]);
        chain.mine_with(vec![sweep]);
        chain.mine_blocks(protocol::chain_watch::FINAL_DEPTH - 2);
        engine.sync(&NoSwapTx).await.unwrap();
        assert_eq!(
            ended(musig(Some(&engine), Arc::default())).await,
            ("live".to_owned(), false),
            "FINAL_DEPTH - 1 deep"
        );
        chain.mine();
        engine.sync(&NoSwapTx).await.unwrap();
        assert_eq!(ended(musig(Some(&engine), Arc::default())).await, live());
        assert_eq!(
            ended(musig(None, Arc::default())).await,
            ("live".to_owned(), false),
            "no chain engine"
        );
        let degraded = Arc::new(DurableTrades::default());
        degraded.mark_degraded_for_test(&trade_id);
        assert_eq!(
            ended(musig(Some(&engine), degraded)).await,
            ("degraded".to_owned(), false)
        );
        // A store that holds another row of the trade, which is in Deposit, than it committed.
        let moved = tempfile::tempdir().unwrap();
        let durable = Arc::new(DurableTrades::in_dir(moved.path().into(), Arc::default()));
        let wallet = crate::durable_trades::tests::StoreWallet::new(
            crate::protocol::trade_tests::TestWallet::funded(0),
        );
        let loaded = TradeModelMemoryStore::default();
        durable.open(&loaded, &wallet).await.unwrap();
        let model = trade_models.get_trade_model(&trade_id).unwrap();
        durable.commit(&model.lock().unwrap()).unwrap();
        let stored = || musig(Some(&engine), Arc::clone(&durable));
        assert_eq!(ended(stored()).await, live());
        in_store(&stored(), MOVE_ROW);
        assert_eq!(ended(stored()).await, ("unsettled".to_owned(), false));
        // A store that holds no commit of the trade: still in setup.
        let uncommitted = Arc::new(DurableTrades::in_dir(
            store.path().to_path_buf(),
            Arc::default(),
        ));
        assert_eq!(
            ended(musig(Some(&engine), uncommitted)).await,
            ("setup".to_owned(), false)
        );
    }

    #[tokio::test]
    async fn an_early_or_unknown_subscription_is_refused_before_any_chain_call() {
        let musig = MusigImpl {
            trade_models: Arc::default(),
            steps: Arc::default(),
            trade_wallet: None,
            chain_engine: Some(Arc::new(ChainEngine::new(
                Arc::new(NoChain),
                Arc::new(chain::mock::MockChain::new()),
                Arc::new(MemoryOutbox::default()),
                0,
            ))),
            durable: Arc::default(),
            fee_estimator: Arc::default(),
            setup_starts: Arc::default(),
            wait_limit: WaitLimit::default(),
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

    /// A trade wallet over a test wallet, which records every tx it is asked to publish. Its
    /// first `publish` has an unknown outcome unless `failed` starts set, as it does for every
    /// test that is not about that failure.
    struct TestTradeWallet {
        wallet: tokio::sync::Mutex<crate::protocol::trade_tests::TestWallet>,
        failed: std::sync::atomic::AtomicBool,
        published: Mutex<Vec<Transaction>>,
    }

    impl TestTradeWallet {
        fn new(wallet: crate::protocol::trade_tests::TestWallet) -> Self {
            Self {
                wallet: tokio::sync::Mutex::new(wallet),
                failed: std::sync::atomic::AtomicBool::new(false),
                published: Mutex::default(),
            }
        }

        fn published(&self) -> Vec<Transaction> {
            self.published.lock().unwrap().clone()
        }
    }

    #[tonic::async_trait]
    impl TradeWallet for TestTradeWallet {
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
            self.published.lock().unwrap().push(tx.clone());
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
            steps: Arc::default(),
            trade_wallet: Some(Arc::new(TestTradeWallet::new(seller.wallet))),
            chain_engine: Some(Arc::clone(&engine)),
            durable: Arc::default(),
            fee_estimator: Arc::default(),
            setup_starts: Arc::default(),
            wait_limit: WaitLimit::default(),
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
    #[expect(
        clippy::too_many_lines,
        reason = "one scenario: the driver's close, then the late G before and after a restart"
    )]
    async fn a_late_g_after_the_drivers_own_forced_close_is_illegal_state_and_stays_forced() {
        // bisq2 relies on this: once the chain driver sent the
        // seller's due Swap Tx and closed the trade Forced, the buyer's late G gets ILLEGAL_STATE,
        // permanent, the same on a repeat and after a restart, and the trade stays Forced. The
        // share is kept all the same (a received secret is committed before the transition is
        // tried, ADR-0004 D3), as the Swap Tx no longer needs it.
        use crate::protocol::trade_tests::{Trade, trade_with_signed_swap_tx};
        let mut trade = trade_with_signed_swap_tx().unwrap();
        trade.seller.model.set_seller_ready_to_release().unwrap();
        let f = *trade
            .seller
            .model
            .my_private_key_share_for_peer_output()
            .unwrap();
        Trade::close_with(&mut trade.buyer, f).unwrap();
        let g = trade
            .buyer
            .model
            .my_private_key_share_for_peer_output()
            .unwrap()
            .serialize()
            .to_vec();
        let deposit_tx = trade
            .buyer
            .model
            .signed_deposit_tx_with(trade.seller.model.deposit_psbt().unwrap().clone())
            .unwrap();
        let mut seller = trade.seller;
        let trade_id = seller.model.trade_id().to_owned();
        let chain = Arc::new(chain::mock::MockChain::new());
        let engine = Arc::new(ChainEngine::new(
            Arc::clone(&chain) as _,
            Arc::clone(&chain) as _,
            Arc::new(MemoryOutbox::default()),
            0,
        ));
        engine.track(&trade_id, seller.model.tracked_trade(0).unwrap());
        chain.mine_with(vec![deposit_tx]);
        seller.model.record_release_tip(chain.tip().height);
        let trade_models = Arc::new(TradeModelMemoryStore::default());
        assert!(trade_models.add_trade_model(seller.model));
        let driver = ChainDriver {
            engine: Arc::clone(&engine),
            trade_models: Arc::clone(&trade_models),
            trade_wallet: None,
            durable: Arc::default(),
            fee_estimator: Arc::default(),
            memory: crate::chain_driver::DriverMemory::default(),
        };
        driver.sync_once().await.unwrap();
        assert!(chain.submissions().is_empty(), "not due yet");
        chain.mine();
        driver.sync_once().await.unwrap();
        // The close is the driver's own send of the due Swap Tx, no CloseTrade's: the one
        // tx sent is the one that reveals the seller's share to the buyer, and it is queued.
        let sent: Vec<_> = chain
            .submissions()
            .iter()
            .map(|s| s.main_tx().clone())
            .collect();
        let [swap_tx] = sent.as_slice() else {
            panic!("one tx sent: {sent:?}");
        };
        assert!(
            trade.buyer.model.reveals_sellers_share(swap_tx),
            "the Swap Tx"
        );
        assert!(
            engine.is_queued(swap_tx.compute_txid()),
            "the driver queued the Swap Tx"
        );
        let musig = MusigImpl {
            trade_models,
            steps: Arc::default(),
            trade_wallet: Some(Arc::new(TestTradeWallet::new(seller.wallet))),
            chain_engine: Some(engine),
            durable: Arc::default(),
            fee_estimator: Arc::default(),
            setup_starts: Arc::default(),
            wait_limit: WaitLimit::default(),
        };
        assert_eq!(
            state_of(&musig),
            TradeState::TradeClosed(ClosureType::Forced),
            "the driver's own close"
        );
        let late_g = || {
            Request::new(CloseTradeRequest {
                trade_id: trade_id.clone(),
                my_output_peers_prv_key_share: Some(g.clone()),
                ..CloseTradeRequest::default()
            })
        };
        let (restarted, _) = {
            for call in ["first", "repeat"] {
                let refused = musig.close_trade(late_g()).await.expect_err(call);
                assert_eq!(
                    refusal(&refused),
                    (Reason::IllegalState, Outcome::NotAppliedPermanent, None),
                    "{call}: {refused}"
                );
                assert_eq!(
                    state_of(&musig),
                    TradeState::TradeClosed(ClosureType::Forced),
                    "{call}"
                );
            }
            let model = musig.trade_model(&trade_id).unwrap();
            assert!(
                model
                    .lock()
                    .unwrap()
                    .peer_private_key_share_for_my_output()
                    .is_some()
            );
            restarted(&musig, &trade_id)
        };
        let refused = restarted
            .close_trade(late_g())
            .await
            .expect_err("after a restart");
        assert_eq!(
            refusal(&refused),
            (Reason::IllegalState, Outcome::NotAppliedPermanent, None),
            "after a restart: {refused}"
        );
        assert_eq!(
            state_of(&restarted),
            TradeState::TradeClosed(ClosureType::Forced)
        );
        let model = restarted.trade_model(&trade_id).unwrap();
        assert!(
            model
                .lock()
                .unwrap()
                .peer_private_key_share_for_my_output()
                .is_some(),
            "the share survived the record"
        );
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
            steps: Arc::default(),
            trade_wallet: Some(Arc::new(TestTradeWallet::new(
                crate::protocol::trade_tests::TestWallet::funded(0),
            ))),
            chain_engine: Some(Arc::clone(&engine)),
            durable: Arc::default(),
            fee_estimator: Arc::default(),
            setup_starts: Arc::default(),
            wait_limit: WaitLimit::default(),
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

    /// Where a trade's Deposit Tx is when its Warning Tx is to be posted.
    #[derive(Clone, Copy, Debug)]
    enum DepositAt {
        /// The engine has never synced the trade.
        Unsynced,
        Unconfirmed,
        /// In a block with this many blocks on top of it.
        Buried(u32),
    }

    /// The first tip at which a node takes the Warning Tx: W - 1 blocks on the deposit's.
    const WARNING_VALID: DepositAt =
        DepositAt::Buried(protocol::timelocks::REGTEST_TIMELOCKS.warning as u32 - 1);

    /// The poster's side of a set-up trade, the seller's unless `buyer_posts`, with a spare
    /// confirmed coin of `spare` unless it is zero, tracked by an engine with `outbox` on a mock
    /// chain whose relay floor is `relay_floor`, and its Deposit Tx at `deposit`.
    struct Posting {
        trade_id: String,
        trade_models: Arc<TradeModelMemoryStore>,
        engine: Arc<ChainEngine>,
        chain: Arc<chain::mock::MockChain>,
        driver: ChainDriver,
        wallet: Option<Box<crate::protocol::trade_tests::TestWallet>>,
        /// The other trader's signed Warning Tx, which spends the same deposit outputs.
        peer_warning: Transaction,
    }

    impl Posting {
        async fn new(
            relay_floor: Option<FeeRate>,
            spare: Amount,
            deposit: DepositAt,
            outbox: Arc<dyn crate::chain_engine::Outbox>,
        ) -> Self {
            Self::of(false, relay_floor, spare, deposit, outbox).await
        }

        async fn of(
            buyer_posts: bool,
            relay_floor: Option<FeeRate>,
            spare: Amount,
            deposit: DepositAt,
            outbox: Arc<dyn crate::chain_engine::Outbox>,
        ) -> Self {
            // Built apart, so that the future holds no trade across its awaits.
            let (posting, deposit_tx) = Self::build(buyer_posts, relay_floor, spare, outbox);
            match deposit {
                DepositAt::Unsynced => {}
                DepositAt::Unconfirmed => posting.driver.sync_once().await.unwrap(),
                DepositAt::Buried(blocks) => {
                    posting.chain.mine_with(vec![deposit_tx]);
                    posting.chain.mine_blocks(blocks);
                    posting.driver.sync_once().await.unwrap();
                }
            }
            posting
        }

        fn build(
            buyer_posts: bool,
            relay_floor: Option<FeeRate>,
            spare: Amount,
            outbox: Arc<dyn crate::chain_engine::Outbox>,
        ) -> (Self, Transaction) {
            let trade = crate::protocol::trade_tests::Trade::set_up(true).unwrap();
            let deposit_tx = trade
                .buyer
                .model
                .signed_deposit_tx_with(trade.seller.model.deposit_psbt().unwrap().clone())
                .unwrap();
            let (mut poster, peer) = if buyer_posts {
                (trade.buyer, trade.seller)
            } else {
                (trade.seller, trade.buyer)
            };
            let peer_warning = peer.model.my_warning_tx().unwrap().tx;
            if spare > Amount::ZERO {
                poster.wallet.add_confirmed_coin(spare).unwrap();
            }
            let chain = Arc::new(chain::mock::MockChain::new());
            chain.set_relay_floor(relay_floor);
            let engine = Arc::new(ChainEngine::new(
                Arc::clone(&chain) as _,
                Arc::clone(&chain) as _,
                outbox,
                0,
            ));
            engine.track(
                poster.model.trade_id(),
                poster.model.tracked_trade(0).unwrap(),
            );
            let trade_id = poster.model.trade_id().to_owned();
            let trade_models = Arc::new(TradeModelMemoryStore::default());
            assert!(trade_models.add_trade_model(poster.model));
            let driver = ChainDriver {
                engine: Arc::clone(&engine),
                trade_models: Arc::clone(&trade_models),
                trade_wallet: None,
                durable: Arc::default(),
                fee_estimator: Arc::default(),
                memory: crate::chain_driver::DriverMemory::default(),
            };
            let posting = Self {
                trade_id,
                trade_models,
                engine,
                chain,
                driver,
                wallet: Some(Box::new(poster.wallet)),
                peer_warning,
            };
            (posting, deposit_tx)
        }

        /// The poster's daemon over the posting's wallet; there is one wallet, so one daemon.
        fn daemon(&mut self) -> MusigImpl {
            MusigImpl {
                trade_models: Arc::clone(&self.trade_models),
                steps: Arc::default(),
                trade_wallet: Some(Arc::new(TestTradeWallet {
                    failed: std::sync::atomic::AtomicBool::new(true),
                    ..TestTradeWallet::new(*self.wallet.take().expect("one daemon"))
                })),
                chain_engine: Some(Arc::clone(&self.engine)),
                durable: Arc::default(),
                fee_estimator: Arc::default(),
                setup_starts: Arc::default(),
                wait_limit: WaitLimit::default(),
            }
        }
    }

    /// The seller's daemon of a [`Posting`] whose Warning Tx is valid, with a memory outbox.
    async fn seller_to_post_a_warning(
        relay_floor: Option<FeeRate>,
        spare: Amount,
    ) -> (MusigImpl, Arc<chain::mock::MockChain>, Arc<MemoryOutbox>) {
        let outbox = Arc::new(MemoryOutbox::default());
        let mut posting =
            Posting::new(relay_floor, spare, WARNING_VALID, Arc::clone(&outbox) as _).await;
        (posting.daemon(), posting.chain, outbox)
    }

    const SPARE: Amount = Amount::from_sat(100_000);

    fn publish_warning() -> Request<PublishWarningTxRequest> {
        Request::new(PublishWarningTxRequest {
            trade_id: "SellerAsTaker".to_owned(),
        })
    }

    fn state_of(musig: &MusigImpl) -> TradeState {
        musig
            .trade_model("SellerAsTaker")
            .unwrap()
            .lock()
            .unwrap()
            .state()
    }

    fn kwu(sat: u64) -> FeeRate {
        FeeRate::from_sat_per_kwu(sat)
    }

    /// An estimator that always answers `rate`, or never with `None`.
    fn estimator(rate: Option<FeeRate>) -> Arc<FeeEstimator> {
        struct NoEstimate;
        impl crate::fee_estimate::FeeSource for NoEstimate {
            fn fetch(&self, _: u16) -> chain::observe::BoxFuture<'_, Option<FeeRate>> {
                Box::pin(async { None })
            }
        }
        Arc::new(FeeEstimator::new(match rate {
            Some(rate) => Arc::new(crate::fee_estimate::FixedFeeSource(rate)),
            None => Arc::new(NoEstimate),
        }))
    }

    /// The fees of a Warning Tx and its child as a package, and whether they lift it to `target`
    /// on the vsizes a node rounds up per tx.
    fn package_reaches(
        musig: &MusigImpl,
        warning: &Transaction,
        child: &Transaction,
        spare: Amount,
        target: FeeRate,
    ) -> bool {
        let warning_fee = musig
            .trade_model("SellerAsTaker")
            .unwrap()
            .lock()
            .unwrap()
            .my_warning_tx()
            .unwrap()
            .fee;
        let anchor = warning.output[1].value;
        let child_fee = anchor + spare - child.output.iter().map(|o| o.value).sum::<Amount>();
        let vsize = (warning.vsize() + child.vsize()) as u64;
        warning_fee + child_fee >= target.fee_vb(vsize).unwrap()
    }

    #[tokio::test]
    async fn a_warning_below_the_relay_floor_goes_out_in_a_package_after_its_state_is_set() {
        // The Warning Tx, presigned at 2,500 sat/kwu, under a floor of 10,000.
        let (musig, chain, outbox) = seller_to_post_a_warning(Some(kwu(10_000)), SPARE).await;
        let response = musig
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        let warning: Transaction = consensus::deserialize(&response.warning_tx).unwrap();
        let child: Transaction =
            consensus::deserialize(response.cpfp_child_tx.as_deref().expect("a child")).unwrap();
        assert_eq!(
            child.input[0].previous_output,
            bdk_wallet::bitcoin::OutPoint::new(warning.compute_txid(), 1),
            "the anchor"
        );
        assert!(package_reaches(
            &musig,
            &warning,
            &child,
            SPARE,
            kwu(10_000)
        ));
        assert_eq!(state_of(&musig), TradeState::SellersWarning);
        let package = Submission::Package {
            parent: warning,
            child: child.clone(),
        };
        let queued: Vec<_> = outbox.entries().into_iter().map(|e| e.submission).collect();
        assert_eq!(queued, vec![package.clone()]);
        assert!(chain.submissions().contains(&package));
        let wallet = Arc::clone(musig.trade_wallet().unwrap());
        assert!(
            wallet
                .lock()
                .await
                .unwrap()
                .is_utxo_locked(child.input[1].previous_output),
            "the child's coin is kept for it"
        );

        // A retry is answered from the step: the same child, queued once, submitted again.
        let retried = musig
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        assert_eq!(retried, response);
        assert_eq!(outbox.entries().len(), 1);
        let sent = chain
            .submissions()
            .iter()
            .filter(|s| **s == package)
            .count();
        assert_eq!(sent, 2);
    }

    #[tokio::test]
    async fn a_warning_package_goes_out_whole_on_a_p2p_backend_that_only_relays_it() {
        // A compact block filter backend takes packages but only answers `Relayed` or `Unknown`.
        // A package no peer fetched is an unknown outcome and stays queued; the retry
        // submits it again, never the parent below the floor alone.
        let (musig, chain, outbox) = seller_to_post_a_warning(Some(kwu(10_000)), SPARE).await;
        chain.script_outcome(Some(chain::observe::BroadcastOutcome::Unknown(
            "no peer fetched it".to_owned(),
        )));
        let err = musig
            .publish_warning_tx(publish_warning())
            .await
            .expect_err("no peer fetched the package");
        assert_eq!(err.code(), tonic::Code::Internal, "{err}");
        assert_eq!(state_of(&musig), TradeState::SellersWarning);

        chain.script_outcome(Some(chain::observe::BroadcastOutcome::Relayed));
        let response = musig
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        let package = Submission::Package {
            parent: consensus::deserialize(&response.warning_tx).unwrap(),
            child: consensus::deserialize(response.cpfp_child_tx.as_deref().expect("a child"))
                .unwrap(),
        };
        let queued: Vec<_> = outbox.entries().into_iter().map(|e| e.submission).collect();
        assert_eq!(queued, vec![package.clone()]);
        assert_eq!(chain.submissions(), vec![package.clone(), package]);
    }

    #[tokio::test]
    async fn a_warning_that_pays_the_target_goes_out_alone() {
        // A known relay floor below the presigned rate, and no estimate above it.
        let (musig, chain, outbox) = seller_to_post_a_warning(Some(kwu(1_000)), SPARE).await;
        let response = musig
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.cpfp_child_tx, None);
        let warning: Transaction = consensus::deserialize(&response.warning_tx).unwrap();
        let single = Submission::Single(warning);
        assert_eq!(
            outbox
                .entries()
                .into_iter()
                .map(|e| e.submission)
                .collect::<Vec<_>>(),
            vec![single.clone()]
        );
        assert_eq!(chain.submissions(), vec![single]);
        assert_eq!(state_of(&musig), TradeState::SellersWarning);
    }

    #[tokio::test]
    async fn a_trader_whose_peer_stalls_after_both_signed_a_custom_payout_posts_its_warning() {
        // ADR-0006 D6: nothing automatic follows a stalled custom payout, and the own
        // Warning Tx stays the way out of `CustomPayoutSigned`. Once posted, the trade takes no
        // custom close and signs no other payout; the signed one only replays (ADR-0009 D4).
        let (musig, chain, _) = seller_to_post_a_warning(Some(kwu(1_000)), SPARE).await;
        // Above the relay floor, which 1,000 sat/kwu misses (see the D1 test below).
        let signed = musig
            .sign_custom_payout_tx(custom_payout_request("SellerAsTaker", 100_000, 1_100))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(state_of(&musig), TradeState::CustomPayoutSigned);
        assert_eq!(
            chain.submissions(),
            vec![],
            "nothing is sent while the peer stalls"
        );
        musig.publish_warning_tx(publish_warning()).await.unwrap();
        assert_eq!(state_of(&musig), TradeState::SellersWarning);
        let refused = musig
            .custom_close_trade(custom_close("SellerAsTaker", &signed.psbt))
            .await
            .expect_err("our Warning Tx is out");
        assert_eq!(reason_of(&refused), Reason::IllegalState, "{refused}");
        let replayed = musig
            .sign_custom_payout_tx(custom_payout_request("SellerAsTaker", 100_000, 1_100))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(replayed, signed);
        let refused = musig
            .sign_custom_payout_tx(custom_payout_request("SellerAsTaker", 120_000, 1_100))
            .await
            .expect_err("our Warning Tx is out");
        assert_eq!(reason_of(&refused), Reason::ConflictingReplay, "{refused}");
        assert_eq!(state_of(&musig), TradeState::SellersWarning);
        // The same answers after a restart, from the record, with no step stored.
        let (restarted, _) = restarted(&musig, "SellerAsTaker");
        let replayed = restarted
            .sign_custom_payout_tx(custom_payout_request("SellerAsTaker", 100_000, 1_100))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(replayed, signed);
        let refused = restarted
            .sign_custom_payout_tx(custom_payout_request("SellerAsTaker", 120_000, 1_100))
            .await
            .expect_err("other values");
        assert_eq!(reason_of(&refused), Reason::ConflictingReplay, "{refused}");
    }

    #[tokio::test]
    async fn a_fresh_estimate_above_the_relay_floor_sets_the_rate_of_the_child() {
        // ADR-0003 D1 through the handler: a fresh estimate of 10,000 sat/kwu over a relay floor
        // of 2,000 makes the target; an estimator that has no answer leaves the floors.
        let (mut musig, _, _) = seller_to_post_a_warning(Some(kwu(2_000)), SPARE).await;
        musig.fee_estimator = estimator(Some(kwu(10_000)));
        let response = musig
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        let warning: Transaction = consensus::deserialize(&response.warning_tx).unwrap();
        let child: Transaction =
            consensus::deserialize(response.cpfp_child_tx.as_deref().expect("a child")).unwrap();
        assert!(package_reaches(
            &musig,
            &warning,
            &child,
            SPARE,
            kwu(10_000)
        ));
        assert!(!package_reaches(
            &musig,
            &warning,
            &child,
            SPARE,
            kwu(11_000)
        ));

        let (mut musig, _, _) = seller_to_post_a_warning(Some(kwu(2_000)), SPARE).await;
        musig.fee_estimator = estimator(None);
        let response = musig
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            response.cpfp_child_tx, None,
            "the presigned 2,500 pays the floors"
        );
    }

    #[tokio::test]
    async fn a_warning_whose_child_cannot_be_had_goes_out_alone_if_it_pays_the_relay_floor() {
        // ADR-0003 D4 (f): an estimate above the presigned rate asks for a child, but a wallet
        // without a spare coin cannot fund one, and at the cap rate the package would pass the
        // spend cap. The Warning Tx pays the relay floor of 2,000, so a node takes it alone.
        for (estimate, spare) in [
            (kwu(10_000), Amount::ZERO),
            (fees::FEE_RATE_CAP, Amount::ONE_BTC),
        ] {
            let (mut musig, chain, outbox) =
                seller_to_post_a_warning(Some(kwu(2_000)), spare).await;
            musig.fee_estimator = estimator(Some(estimate));
            let response = musig
                .publish_warning_tx(publish_warning())
                .await
                .unwrap()
                .into_inner();
            assert_eq!(response.cpfp_child_tx, None, "{estimate}");
            let single = Submission::Single(consensus::deserialize(&response.warning_tx).unwrap());
            let queued: Vec<_> = outbox.entries().into_iter().map(|e| e.submission).collect();
            assert_eq!(queued, vec![single.clone()]);
            assert_eq!(chain.submissions(), vec![single]);
            assert_eq!(state_of(&musig), TradeState::SellersWarning);
        }
    }

    #[tokio::test]
    async fn a_warning_is_refused_before_any_change_without_an_engine_a_floor_or_its_child() {
        let floor = Some(kwu(10_000));
        // The last: a wallet that could fund a child at a relay floor of the cap rate, but the
        // package would pay more than a quarter of the escrows (ADR-0003 `BUMP_SPEND_CAP_BPS`).
        for (floor, spare, with_engine, refusal) in [
            (
                floor,
                SPARE,
                false,
                (Reason::IllegalState, "no chain engine"),
            ),
            (
                None,
                SPARE,
                true,
                (Reason::ChainBackendUnavailable, "no relay floor"),
            ),
            (
                floor,
                Amount::ZERO,
                true,
                (Reason::InsufficientFunds, "more is needed"),
            ),
            (
                Some(fees::FEE_RATE_CAP),
                Amount::ONE_BTC,
                true,
                (Reason::FeesTooHigh, "above their cap"),
            ),
        ] {
            let outbox = Arc::new(MemoryOutbox::default());
            let mut posting =
                Posting::new(floor, spare, WARNING_VALID, Arc::clone(&outbox) as _).await;
            let mut musig = posting.daemon();
            if !with_engine {
                musig.chain_engine = None;
            }
            let before = state_of(&musig);
            let err = musig
                .publish_warning_tx(publish_warning())
                .await
                .expect_err("refused");
            assert_eq!(reason_of(&err), refusal.0, "{err}");
            assert!(err.message().contains(refusal.1), "{err}");
            assert_eq!(state_of(&musig), before);
            assert_eq!(outbox.entries(), vec![]);
            assert_eq!(posting.chain.submissions(), vec![]);
        }
    }

    #[tokio::test]
    async fn a_warning_refused_as_fees_too_high_goes_out_once_the_fee_market_falls() {
        // ADR-0009 D3, retryable: the target follows the node's relay floor, so the same request
        // goes through once the floor falls from the cap rate.
        let (musig, chain, outbox) =
            seller_to_post_a_warning(Some(fees::FEE_RATE_CAP), Amount::ONE_BTC).await;
        let err = musig
            .publish_warning_tx(publish_warning())
            .await
            .expect_err("refused");
        let (reason, outcome, _) = refusal(&err);
        assert_eq!(
            (reason, outcome),
            (Reason::FeesTooHigh, Outcome::NotAppliedRetryable)
        );
        chain.set_relay_floor(Some(kwu(10_000)));
        let posted = musig
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        assert!(posted.cpfp_child_tx.is_some());
        assert_eq!(outbox.entries().len(), 1);
    }

    #[tokio::test]
    async fn a_warning_is_refused_before_any_change_until_its_lock_from_the_confirmed_deposit_ends()
    {
        // The Warning Tx decides the trade for good, so it is not decided while a node would
        // refuse it: before the engine has seen the deposit, while the deposit is unconfirmed,
        // and at tip h_D + W - 2. From tip h_D + W - 1 it goes out.
        let at_boundary =
            DepositAt::Buried(u32::from(protocol::timelocks::REGTEST_TIMELOCKS.warning) - 2);
        for deposit in [DepositAt::Unsynced, DepositAt::Unconfirmed, at_boundary] {
            let outbox = Arc::new(MemoryOutbox::default());
            let mut posting =
                Posting::new(Some(kwu(1_000)), SPARE, deposit, Arc::clone(&outbox) as _).await;
            let musig = posting.daemon();
            let before = state_of(&musig);
            let err = musig
                .publish_warning_tx(publish_warning())
                .await
                .expect_err("not valid yet");
            assert_eq!(reason_of(&err), Reason::TxNotYetValid, "{deposit:?}: {err}");
            assert_eq!(err.code(), tonic::Code::FailedPrecondition);
            assert_eq!(state_of(&musig), before, "{deposit:?}");
            assert_eq!(outbox.entries(), vec![], "{deposit:?}");
            assert_eq!(posting.chain.submissions(), vec![], "{deposit:?}");

            if matches!(deposit, DepositAt::Buried(_)) {
                // One block later, at the first tip a node takes it at.
                posting.chain.mine();
                posting.driver.sync_once().await.unwrap();
                musig.publish_warning_tx(publish_warning()).await.unwrap();
                assert_eq!(state_of(&musig), TradeState::SellersWarning);
                assert_eq!(outbox.entries().len(), 1);
            }
        }
    }

    #[tokio::test]
    async fn a_rerun_of_a_step_that_queued_its_warning_answers_from_the_queue() {
        // A daemon that queued the package and then lost the step's stored response (a restart
        // in between, as the step store is in memory) builds no second child from other coins:
        // the only spare coin is locked for the first one.
        let outbox = Arc::new(MemoryOutbox::default());
        let mut posting = Posting::new(
            Some(kwu(10_000)),
            SPARE,
            WARNING_VALID,
            Arc::clone(&outbox) as _,
        )
        .await;
        let first = posting.daemon();
        let response = first
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        let child: Transaction =
            consensus::deserialize(response.cpfp_child_tx.as_deref().expect("a child")).unwrap();
        // As after a coin lock that failed once the entry was queued.
        let coin = child.input[1].previous_output;
        let wallet = Arc::clone(first.trade_wallet().unwrap());
        wallet.lock().await.unwrap().unlock_utxo(coin).unwrap();
        let rerun = MusigImpl {
            trade_models: Arc::clone(&first.trade_models),
            steps: Arc::default(),
            trade_wallet: first.trade_wallet.clone(),
            chain_engine: first.chain_engine.clone(),
            durable: Arc::clone(&first.durable),
            fee_estimator: Arc::default(),
            setup_starts: Arc::default(),
            wait_limit: WaitLimit::default(),
        };
        let again = rerun
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        assert_eq!(again, response);
        assert_eq!(outbox.entries().len(), 1);
        assert!(
            wallet.lock().await.unwrap().is_utxo_locked(coin),
            "the rerun locks the child's coin again"
        );
    }

    #[tokio::test]
    async fn either_trader_posts_its_own_warning_with_a_child_of_its_own_anchor() {
        // The buyer's and the seller's Warning Txs differ in escrow, anchor and keys; each
        // poster's child spends its own Warning Tx's anchor and the state is its own Warning.
        for (buyer_posts, own_state) in [
            (true, TradeState::BuyersWarning),
            (false, TradeState::SellersWarning),
        ] {
            let outbox = Arc::new(MemoryOutbox::default());
            let mut posting = Posting::of(
                buyer_posts,
                Some(kwu(10_000)),
                SPARE,
                WARNING_VALID,
                Arc::clone(&outbox) as _,
            )
            .await;
            let trade_id = posting.trade_id.clone();
            let musig = posting.daemon();
            let own = musig
                .trade_model(&trade_id)
                .unwrap()
                .lock()
                .unwrap()
                .my_warning_tx()
                .unwrap();
            assert_ne!(own.tx, posting.peer_warning);
            let response = musig
                .publish_warning_tx(Request::new(PublishWarningTxRequest {
                    trade_id: trade_id.clone(),
                }))
                .await
                .unwrap()
                .into_inner();
            let warning: Transaction = consensus::deserialize(&response.warning_tx).unwrap();
            assert_eq!(warning, own.tx, "{trade_id}");
            let child: Transaction =
                consensus::deserialize(response.cpfp_child_tx.as_deref().expect("a child"))
                    .unwrap();
            assert_eq!(
                child.input[0].previous_output,
                bdk_wallet::bitcoin::OutPoint::new(warning.compute_txid(), own.anchor_vout),
                "{trade_id}: the poster's anchor"
            );
            let state = musig
                .trade_model(&trade_id)
                .unwrap()
                .lock()
                .unwrap()
                .state();
            assert_eq!(state, own_state, "{trade_id}");
            let queued: Vec<_> = outbox.entries().into_iter().map(|e| e.submission).collect();
            assert_eq!(
                queued,
                vec![Submission::Package {
                    parent: warning,
                    child: child.clone(),
                }],
                "{trade_id}"
            );
            let wallet = Arc::clone(musig.trade_wallet().unwrap());
            assert!(
                wallet
                    .lock()
                    .await
                    .unwrap()
                    .is_utxo_locked(child.input[1].previous_output),
                "{trade_id}"
            );
        }
    }

    #[tokio::test]
    async fn a_warning_is_refused_before_any_change_once_the_peers_warning_spent_its_inputs() {
        // The peer's Warning Tx spends BP and SP, so ours can never confirm: the trade is not
        // moved into its own Warning state, from which it could not reach the peer's closures.
        let outbox = Arc::new(MemoryOutbox::default());
        let mut posting = Posting::new(
            Some(kwu(10_000)),
            SPARE,
            WARNING_VALID,
            Arc::clone(&outbox) as _,
        )
        .await;
        posting.chain.mine_with(vec![posting.peer_warning.clone()]);
        posting.driver.sync_once().await.unwrap();
        let musig = posting.daemon();
        let before = state_of(&musig);
        let err = musig
            .publish_warning_tx(publish_warning())
            .await
            .expect_err("refused");
        assert_eq!(reason_of(&err), Reason::InputsSpent, "{err}");
        assert!(err.message().contains("Warning(Buyer)"), "{err}");
        assert_eq!(state_of(&musig), before);
        assert_eq!(outbox.entries(), vec![]);
        assert_eq!(posting.chain.submissions(), vec![]);
    }

    #[test]
    fn only_a_spend_of_a_payout_by_another_tx_or_a_deposit_conflict_blocks_our_warning() {
        use crate::chain_engine::SpendStatus;
        let ours = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![],
        };
        let other = Transaction {
            lock_time: LockTime::from_consensus(1),
            ..ours.clone()
        };
        let status = |watched, class, tx: &Transaction| TradeChainStatus {
            revision: 0,
            tip_height: 100,
            deposit: crate::chain_engine::TxChainStatus {
                txid: Txid::all_zeros(),
                confirmations: 10,
                block_height: Some(90),
            },
            spends: vec![SpendStatus {
                watched,
                class,
                tx: Arc::new(tx.clone()),
                txid: tx.compute_txid(),
                confirmations: 1,
                block: chain::observe::BlockRef {
                    height: 100,
                    hash: BlockHash::all_zeros(),
                },
            }],
            alerts: vec![],
        };
        let ours_id = ours.compute_txid();
        for watched in [WatchedOutput::BuyerPayout, WatchedOutput::SellerPayout] {
            for class in [
                SpendClass::Warning(Party::Buyer),
                SpendClass::Swap,
                SpendClass::CustomPayout,
                SpendClass::PayoutSweep(Party::Seller),
                SpendClass::UnknownSpend,
            ] {
                let err = check_warning_inputs_unspent(ours_id, &status(watched, class, &other))
                    .expect_err("blocked");
                assert_eq!(
                    reason_of(&err),
                    Reason::InputsSpent,
                    "{watched:?} {class:?}"
                );
            }
            let mine = status(watched, SpendClass::Warning(Party::Seller), &ours);
            check_warning_inputs_unspent(ours_id, &mine).unwrap();
            assert!(spent_by(&mine, ours_id));
        }
        let conflicted = status(
            WatchedOutput::DepositInput,
            SpendClass::DepositConflicted,
            &other,
        );
        check_warning_inputs_unspent(ours_id, &conflicted).expect_err("no deposit");
        // A spend of an escrow comes after a Warning Tx, whose own spend of BP and SP decides.
        let escrow = status(
            WatchedOutput::Escrow(Party::Buyer),
            SpendClass::Redirect(Party::Seller),
            &other,
        );
        check_warning_inputs_unspent(ours_id, &escrow).unwrap();
    }

    #[tokio::test]
    async fn a_rerun_after_our_warning_went_final_answers_without_a_child() {
        // The engine drops the entry of a final Warning Tx, and a restart loses the stored step:
        // the rerun answers with the Warning Tx alone, builds no child, locks no coin and
        // submits nothing.
        let outbox = Arc::new(MemoryOutbox::default());
        let mut posting = Posting::new(
            Some(kwu(10_000)),
            SPARE,
            WARNING_VALID,
            Arc::clone(&outbox) as _,
        )
        .await;
        let first = posting.daemon();
        let response = first
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        let warning: Transaction = consensus::deserialize(&response.warning_tx).unwrap();
        let child: Transaction =
            consensus::deserialize(response.cpfp_child_tx.as_deref().expect("a child")).unwrap();
        posting
            .chain
            .mine_with(vec![warning.clone(), child.clone()]);
        posting
            .chain
            .mine_blocks(protocol::chain_watch::FINAL_DEPTH);
        posting.driver.sync_once().await.unwrap();
        // The claim of our escrow is due by now, and queued; the Warning Tx is not.
        assert!(
            !outbox
                .entries()
                .iter()
                .any(|e| e.txid() == warning.compute_txid()),
            "final, so dropped"
        );
        let wallet = Arc::clone(first.trade_wallet().unwrap());
        let coin = child.input[1].previous_output;
        wallet.lock().await.unwrap().unlock_utxo(coin).unwrap();
        let submitted = posting.chain.submissions().len();

        let rerun = MusigImpl {
            steps: Arc::default(),
            trade_wallet: first.trade_wallet.clone(),
            chain_engine: first.chain_engine.clone(),
            trade_models: Arc::clone(&first.trade_models),
            durable: Arc::clone(&first.durable),
            fee_estimator: Arc::default(),
            setup_starts: Arc::default(),
            wait_limit: WaitLimit::default(),
        };
        let again = rerun
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        assert_eq!(again.warning_tx, response.warning_tx);
        assert_eq!(again.cpfp_child_tx, None);
        assert!(
            !outbox
                .entries()
                .iter()
                .any(|e| e.txid() == warning.compute_txid()),
            "the Warning Tx is not queued again"
        );
        assert_eq!(posting.chain.submissions().len(), submitted);
        assert!(!wallet.lock().await.unwrap().is_utxo_locked(coin));
    }

    #[tokio::test]
    async fn a_warning_the_backend_does_not_take_stays_queued_and_the_retry_submits_it_again() {
        // After the commit a refusal of the backend, even one for the lock, is "maybe applied":
        // the trade is in its own Warning state and the package stays queued.
        let (musig, chain, outbox) = seller_to_post_a_warning(Some(kwu(10_000)), SPARE).await;
        // The detail says maybe applied for each outcome; the message names it for logs and
        // people, in a form that is no contract for a client (ADR-0005 Open point 17).
        for outcome in [
            chain::observe::BroadcastOutcome::NotYetValid { retry_at_tip: None },
            chain::observe::BroadcastOutcome::FeeTooLow,
            chain::observe::BroadcastOutcome::Unknown("no peer fetched the tx".to_owned()),
        ] {
            chain.script_outcome(Some(outcome.clone()));
            let err = musig
                .publish_warning_tx(publish_warning())
                .await
                .expect_err("not taken");
            assert_eq!(
                reason_of(&err),
                Reason::BroadcastFailed,
                "{outcome:?}: {err}"
            );
            let detail = error::detail(&err).expect("a detail");
            assert_eq!(detail.outcome(), Outcome::MaybeApplied);
            assert!(err.message().contains(&format!("({outcome:?})")), "{err}");
            let queued = outbox.entries();
            assert_eq!(queued.len(), 1, "{outcome:?}");
            assert_eq!(detail.txid, Some(queued[0].txid().to_string()));
            assert_eq!(state_of(&musig), TradeState::SellersWarning);
        }
        chain.script_outcome(None);
        let submitted = chain.submissions().len();
        let response = musig
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        assert!(response.cpfp_child_tx.is_some());
        assert_eq!(chain.submissions().len(), submitted + 1);
        assert_eq!(outbox.entries().len(), 1);
    }

    /// An outbox whose puts fail while `failing` is set.
    #[derive(Default)]
    struct FlakyOutbox {
        inner: MemoryOutbox,
        failing: std::sync::atomic::AtomicBool,
    }

    impl crate::chain_engine::Outbox for FlakyOutbox {
        fn put(&self, entry: OutboxEntry) -> Result<(), chain::ChainApiError> {
            if self.failing.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(chain_error());
            }
            self.inner.put(entry)
        }

        fn entries(&self) -> Vec<OutboxEntry> {
            self.inner.entries()
        }

        fn remove(&self, txid: Txid) {
            self.inner.remove(txid);
        }
    }

    #[tokio::test]
    async fn sign_custom_payout_tx_waits_for_a_confirmed_deposit_and_refuses_spent_inputs() {
        // ADR-0006 D1, INV-0006-07 (the daemon's part): with a chain engine a new signature needs
        // the Deposit Tx in a block and BP and SP unspent, all checked before the wallet is asked,
        // and a refusal changes nothing.
        struct NoKeys;
        impl TradeOracle for NoKeys {
            fn holds_seller_payout_key(&self, _: &str) -> bool {
                false
            }

            fn reveals_sellers_share(&self, _: &str, _: &Transaction) -> bool {
                false
            }
        }
        let request = || custom_payout_request("SellerAsTaker", 100_000, 1_001);
        for deposit in [DepositAt::Unsynced, DepositAt::Unconfirmed] {
            let outbox = Arc::new(MemoryOutbox::default());
            let mut posting = Posting::new(Some(kwu(1_000)), Amount::ZERO, deposit, outbox).await;
            let musig = posting.daemon();
            let refused = musig
                .sign_custom_payout_tx(request())
                .await
                .expect_err("no confirmed deposit");
            assert_eq!(reason_of(&refused), Reason::TxNotYetValid, "{refused}");
            assert_eq!(state_of(&musig), TradeState::Deposit);
        }
        let outbox = Arc::new(MemoryOutbox::default());
        let mut posting =
            Posting::new(Some(kwu(1_000)), Amount::ZERO, DepositAt::Buried(0), outbox).await;
        // The engine sees the spend before the driver acts on it, so the trade is in Deposit.
        posting.chain.mine_with(vec![posting.peer_warning.clone()]);
        posting.engine.sync(&NoKeys).await.unwrap();
        let musig = posting.daemon();
        let refused = musig
            .sign_custom_payout_tx(request())
            .await
            .expect_err("the peer's Warning Tx spent BP and SP");
        assert_eq!(reason_of(&refused), Reason::InputsSpent, "{refused}");
        assert_eq!(state_of(&musig), TradeState::Deposit);

        // Under the node's relay floor of 1,000 sat/kwu the node would not take the payout, so
        // neither a preview nor a signature is given. A node prices the vsize rounded up: at the
        // floor's own rate the 1,182 wu pay 1,182 sat, and the 296 vB need 1,184, which 1,001
        // sat/kwu pays. A stale status shows no unspent input.
        let outbox = Arc::new(MemoryOutbox::default());
        let mut posting =
            Posting::new(Some(kwu(1_000)), Amount::ZERO, DepositAt::Buried(0), outbox).await;
        let musig = posting.daemon();
        let below = || custom_payout_request("SellerAsTaker", 100_000, 1_000);
        let refused = musig
            .preview_custom_payout_tx(below())
            .await
            .expect_err("below the relay floor");
        assert_eq!(reason_of(&refused), Reason::FeeTooLow, "{refused}");
        let refused = musig
            .sign_custom_payout_tx(below())
            .await
            .expect_err("below the relay floor");
        assert_eq!(reason_of(&refused), Reason::FeeTooLow, "{refused}");
        let detail = error::detail(&refused).expect("a detail");
        assert_eq!(detail.field.as_deref(), Some("feeRate"));
        let preview = musig
            .preview_custom_payout_tx(request())
            .await
            .unwrap()
            .into_inner();
        assert_eq!(preview.fee, 1_184);
        posting.engine.mark_stale();
        let refused = musig
            .sign_custom_payout_tx(request())
            .await
            .expect_err("a stale chain status");
        assert_eq!(
            reason_of(&refused),
            Reason::ChainBackendUnavailable,
            "{refused}"
        );
        assert_eq!(state_of(&musig), TradeState::Deposit);
        posting.engine.sync(&NoKeys).await.unwrap();
        musig.sign_custom_payout_tx(request()).await.unwrap();
        assert_eq!(state_of(&musig), TradeState::CustomPayoutSigned);

        // A node that gives no relay floor gets no new signature, retryably: the preview, which
        // signs nothing, still answers.
        let outbox = Arc::new(MemoryOutbox::default());
        let mut posting = Posting::new(None, Amount::ZERO, DepositAt::Buried(0), outbox).await;
        let musig = posting.daemon();
        musig.preview_custom_payout_tx(request()).await.unwrap();
        let refused = musig
            .sign_custom_payout_tx(request())
            .await
            .expect_err("no relay floor");
        assert_eq!(
            reason_of(&refused),
            Reason::ChainBackendUnavailable,
            "{refused}"
        );
        assert_eq!(state_of(&musig), TradeState::Deposit);
        posting.chain.set_relay_floor(Some(kwu(1_000)));
        musig.sign_custom_payout_tx(request()).await.unwrap();
        assert_eq!(state_of(&musig), TradeState::CustomPayoutSigned);
    }

    #[test]
    fn a_custom_payout_pays_the_relay_floor_of_its_vsize_rounded_up() {
        // A node asks a fee of the floor times the vsize rounded up: 2 sat/vB of 296 vB is 592
        // sat, while 500 sat/kwu of 1,182 wu is 591.
        let weight = protocol::transaction::SIGNED_CUSTOM_PAYOUT_TX_WEIGHT;
        let floor = kwu(500);
        let fee = floor.checked_mul_by_weight(weight).unwrap();
        assert_eq!(fee, Amount::from_sat(591));
        let refused = check_custom_payout_relay_floor(fee, weight, floor).unwrap_err();
        assert_eq!(reason_of(&refused), Reason::FeeTooLow, "{refused}");
        check_custom_payout_relay_floor(Amount::from_sat(592), weight, floor).unwrap();
        let refused =
            check_custom_payout_relay_floor(Amount::MAX_MONEY, weight, kwu(u64::MAX)).unwrap_err();
        assert_eq!(reason_of(&refused), Reason::FeeTooLow, "{refused}");
    }

    #[test]
    fn every_spend_of_a_custom_payout_input_refuses_a_new_signature() {
        // ADR-0006 D1: any spend of BP or SP, whoever made it, and a conflicted deposit refuse a
        // signature; a spend of an escrow alone does not, as only BP and SP are its inputs.
        use crate::chain_engine::{SpendStatus, TxChainStatus};
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![],
        };
        let status = |spends: Vec<(WatchedOutput, SpendClass)>| TradeChainStatus {
            revision: 0,
            tip_height: 100,
            deposit: TxChainStatus {
                txid: Txid::all_zeros(),
                confirmations: 10,
                block_height: Some(90),
            },
            spends: spends
                .into_iter()
                .map(|(watched, class)| SpendStatus {
                    watched,
                    class,
                    tx: Arc::new(tx.clone()),
                    txid: tx.compute_txid(),
                    confirmations: 0,
                    block: chain::observe::BlockRef {
                        height: 100,
                        hash: BlockHash::all_zeros(),
                    },
                })
                .collect(),
            alerts: vec![],
        };
        for watched in [WatchedOutput::BuyerPayout, WatchedOutput::SellerPayout] {
            for class in [
                SpendClass::Warning(Party::Buyer),
                SpendClass::Warning(Party::Seller),
                SpendClass::Swap,
                SpendClass::CustomPayout,
                SpendClass::PayoutSweep(Party::Buyer),
                SpendClass::UnknownSpend,
            ] {
                let refused = check_custom_payout_inputs(Some(&status(vec![(watched, class)])), "")
                    .expect_err("a spent input");
                assert_eq!(
                    reason_of(&refused),
                    Reason::InputsSpent,
                    "{watched:?} {class:?}"
                );
            }
        }
        let conflicted = status(vec![(
            WatchedOutput::DepositInput,
            SpendClass::DepositConflicted,
        )]);
        let refused = check_custom_payout_inputs(Some(&conflicted), "").expect_err("conflicted");
        assert_eq!(reason_of(&refused), Reason::InputsSpent);
        let escrow_only = status(vec![(
            WatchedOutput::Escrow(Party::Seller),
            SpendClass::Claim(Party::Seller),
        )]);
        check_custom_payout_inputs(Some(&escrow_only), "").unwrap();
        check_custom_payout_inputs(Some(&status(vec![])), "").unwrap();
    }

    #[tokio::test]
    async fn a_timing_out_deposit_refuses_a_new_custom_payout_signature_until_it_is_settled() {
        // ADR-0005 D7, ADR-0006 D1: past its deadline, or with our
        // own input spent by our reclaim, a Deposit Tx in no block may still confirm (the peer
        // holds it), so the refusal is DEPOSIT_RECLAIMING, retryable. Once that spend is final
        // the deposit can never confirm: DEPOSIT_TIMED_OUT, permanent, as for PublishDepositTx.
        // A spend of the peer's input is INPUTS_SPENT. Nothing is signed and the state stays.
        let request = || custom_payout_request("SellerAsTaker", 100_000, 1_001);
        let spend_of = |outpoint| Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![bdk_wallet::bitcoin::TxIn {
                previous_output: outpoint,
                ..Default::default()
            }],
            output: vec![],
        };
        for case in ["deadline", "own input", "own input final", "peer input"] {
            let outbox = Arc::new(MemoryOutbox::default());
            let mut posting = Posting::new(
                Some(kwu(1_000)),
                Amount::ZERO,
                DepositAt::Unconfirmed,
                outbox,
            )
            .await;
            let model = posting
                .trade_models
                .get_trade_model(&posting.trade_id)
                .unwrap();
            let start = posting.chain.tip().height;
            let (deadline, own, peers) = {
                let mut model = model.lock().unwrap();
                model.set_deposit_clock_for_test(Some(start));
                let own = model.my_deposit_inputs().unwrap();
                let inputs = &model.deposit_psbt().unwrap().unsigned_tx.input;
                let peers: Vec<_> = inputs
                    .iter()
                    .map(|i| i.previous_output)
                    .filter(|o| !own.contains(o))
                    .collect();
                (model.reclaim_deadline().unwrap(), own, peers)
            };
            let musig = posting.daemon();
            let expected = match case {
                "deadline" => {
                    posting.chain.mine_blocks(deadline - start - 1);
                    posting.engine.sync(&NoSwapTx).await.unwrap();
                    let refused = musig
                        .sign_custom_payout_tx(request())
                        .await
                        .expect_err("before the deadline");
                    assert_eq!(reason_of(&refused), Reason::TxNotYetValid, "{refused}");
                    posting.chain.mine();
                    (Reason::DepositReclaiming, Outcome::NotAppliedRetryable)
                }
                "own input" => {
                    posting.chain.mine_with(vec![spend_of(own[0])]);
                    (Reason::DepositReclaiming, Outcome::NotAppliedRetryable)
                }
                "own input final" => {
                    posting.chain.mine_with(vec![spend_of(own[0])]);
                    posting
                        .chain
                        .mine_blocks(protocol::chain_watch::FINAL_DEPTH - 1);
                    (Reason::DepositTimedOut, Outcome::NotAppliedPermanent)
                }
                _ => {
                    posting.chain.mine_with(vec![spend_of(peers[0])]);
                    (Reason::InputsSpent, Outcome::NotAppliedPermanent)
                }
            };
            posting.engine.sync(&NoSwapTx).await.unwrap();
            let refused = musig
                .sign_custom_payout_tx(request())
                .await
                .expect_err(case);
            let (reason, outcome) = expected;
            assert_eq!(reason_of(&refused), reason, "{case}: {refused}");
            let detail = error::detail(&refused).map(|d| d.outcome());
            assert_eq!(detail, Some(outcome), "{case}");
            assert_eq!(state_of(&musig), TradeState::Deposit, "{case}");
            assert!(
                model.lock().unwrap().custom_payout().is_none(),
                "{case}: nothing signed"
            );
        }
    }

    #[tokio::test]
    async fn a_deposit_tx_that_confirms_after_its_deadline_lifts_the_custom_payout_refusal() {
        // A Deposit Tx that still confirms after its deadline ends the timeout (depositTimeout
        // reads empty again), so the refusal at the deadline is retryable, and the same request
        // then signs.
        let request = || custom_payout_request("SellerAsTaker", 100_000, 1_001);
        let outbox = Arc::new(MemoryOutbox::default());
        let (mut posting, deposit_tx) =
            Posting::build(false, Some(kwu(1_000)), Amount::ZERO, outbox);
        posting.driver.sync_once().await.unwrap();
        let model = posting
            .trade_models
            .get_trade_model(&posting.trade_id)
            .unwrap();
        let start = posting.chain.tip().height;
        let deadline = {
            let mut model = model.lock().unwrap();
            model.set_deposit_clock_for_test(Some(start));
            model.reclaim_deadline().unwrap()
        };
        let musig = posting.daemon();
        posting.chain.mine_blocks(deadline - start);
        posting.engine.sync(&NoSwapTx).await.unwrap();
        let refused = musig
            .sign_custom_payout_tx(request())
            .await
            .expect_err("timed out");
        assert_eq!(
            refusal(&refused),
            (
                Reason::DepositReclaiming,
                Outcome::NotAppliedRetryable,
                None
            ),
            "{refused}"
        );
        posting.chain.mine_with(vec![deposit_tx]);
        posting.engine.sync(&NoSwapTx).await.unwrap();
        musig
            .sign_custom_payout_tx(request())
            .await
            .expect("the late Deposit Tx in a block");
        assert!(model.lock().unwrap().custom_payout().is_some());
    }

    #[tokio::test]
    async fn our_warning_state_is_stored_before_the_warning_is_queued() -> anyhow::Result<()> {
        // ADR-0004 D3 and ADR-0005 D8 on a daemon with a trade store: the queue fails after the
        // commit, so the stored record, which the failed step goes back to, is our own Warning
        // state with nothing queued. The retry then queues the Warning Tx once.
        use crate::durable_trades::tests::StoreWallet;
        let dir = tempfile::tempdir()?;
        let outbox = Arc::new(FlakyOutbox::default());
        let mut posting = Posting::new(
            Some(kwu(10_000)),
            SPARE,
            WARNING_VALID,
            Arc::clone(&outbox) as _,
        )
        .await;
        let wallet = StoreWallet::new(*posting.wallet.take().expect("the seller's wallet"));
        let mut musig = MusigImpl::with_trade_wallet(Arc::new(wallet))
            .with_trade_store(dir.path().to_path_buf(), Arc::default());
        musig.trade_models = Arc::clone(&posting.trade_models);
        musig.chain_engine = Some(Arc::clone(&posting.engine));
        // Opened with the trade known, so that the sweep keeps its deposit inputs locked.
        musig.trades_ready().await?;
        let trade_id = "SellerAsTaker";
        musig
            .durable
            .commit(&musig.trade_model(trade_id)?.lock().unwrap())?;
        let commits = musig.durable.state_seq(trade_id);

        outbox
            .failing
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let failed = musig
            .publish_warning_tx(publish_warning())
            .await
            .expect_err("the queue fails");
        assert_eq!(reason_of(&failed), Reason::StoreFailure);
        assert_eq!(musig.durable.state_seq(trade_id), commits + 1);
        assert_eq!(state_of(&musig), TradeState::SellersWarning, "as stored");
        assert_eq!(outbox.entries(), vec![]);
        assert_eq!(posting.chain.submissions(), vec![]);

        outbox
            .failing
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let response = musig
            .publish_warning_tx(publish_warning())
            .await?
            .into_inner();
        assert!(response.cpfp_child_tx.is_some());
        assert_eq!(outbox.entries().len(), 1);
        assert_eq!(
            musig.durable.state_seq(trade_id),
            commits + 1,
            "no new commit"
        );
        Ok(())
    }

    // Needs the regtest node of `testenv`, as the regtest tests of `protocol::trade_tests` in
    // this crate's unit target do.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_low_fee_warning_goes_out_with_its_child_through_the_rpc_on_regtest()
    -> anyhow::Result<()> {
        // End to end: PublishWarningTx on a daemon whose chain engine is a Bitcoin Core
        // node (CoreRpcChain) whose mempool minimum has risen above the presigned rate. The
        // handler reads the node's relay floor, builds the child, queues the package and the
        // engine submits it with `submitpackage`; both confirm in the next block.
        use bdk_bitcoind_rpc::bitcoincore_rpc::RpcApi as _;
        use protocol::fees::FEE_RATE_FLOOR;

        use crate::chain_backend::CoreRpcChain;
        use crate::protocol::trade_tests::{
            blocks_until_accepted, fill_mempool_above, mine_exactly, tip_of,
            trade_with_a_confirmed_deposit_at,
        };
        let _watchdog = testenv::procs::Watchdog::for_test(NODE_TEST_BOUND);

        let mut config = testenv::Config::default();
        config.bitcoind.args.extend([
            "-maxmempool=5",
            "-datacarriersize=100000",
            "-minrelaytxfee=0.00001",
        ]);
        let mut env = testenv::TestEnv::new_with_conf(config)?;
        env.mine_blocks(300)?;
        let (trade, _) = trade_with_a_confirmed_deposit_at(&mut env, FEE_RATE_FLOOR)?;
        let seller = trade.seller;
        let own = seller.model.my_warning_tx()?;
        blocks_until_accepted(&mut env, &own.tx)?;
        let client = env.bitcoin_core_rpc_client()?;
        fill_mempool_above(&client, own.fee / own.tx.weight())?;

        let core = Arc::new(CoreRpcChain::new(Arc::new(env.bitcoin_core_rpc_client()?)));
        let outbox = Arc::new(MemoryOutbox::default());
        let engine = Arc::new(ChainEngine::new(
            Arc::clone(&core) as _,
            core as _,
            Arc::clone(&outbox) as _,
            0,
        ));
        engine.track(seller.model.trade_id(), seller.model.tracked_trade(0)?);
        let trade_models = Arc::new(TradeModelMemoryStore::default());
        assert!(trade_models.add_trade_model(seller.model));
        ChainDriver {
            engine: Arc::clone(&engine),
            trade_models: Arc::clone(&trade_models),
            trade_wallet: None,
            durable: Arc::default(),
            fee_estimator: Arc::default(),
            memory: crate::chain_driver::DriverMemory::default(),
        }
        .sync_once()
        .await?;
        let musig = MusigImpl {
            trade_models,
            steps: Arc::default(),
            trade_wallet: Some(Arc::new(TestTradeWallet::new(seller.wallet))),
            chain_engine: Some(engine),
            durable: Arc::default(),
            fee_estimator: Arc::default(),
            setup_starts: Arc::default(),
            wait_limit: WaitLimit::default(),
        };

        let response = musig
            .publish_warning_tx(publish_warning())
            .await?
            .into_inner();
        let warning: Transaction = consensus::deserialize(&response.warning_tx)?;
        let child: Transaction =
            consensus::deserialize(response.cpfp_child_tx.as_deref().expect("a child"))?;
        assert_eq!(warning, own.tx);
        assert_eq!(state_of(&musig), TradeState::SellersWarning);
        let in_mempool = client.get_raw_mempool()?;
        for tx in [&warning, &child] {
            assert!(
                in_mempool.contains(&tx.compute_txid()),
                "{}",
                tx.compute_txid()
            );
        }
        let tip = tip_of(&env)?;
        assert_eq!(mine_exactly(&env, &[&warning, &child])?, tip + 1);
        for tx in [&warning, &child] {
            let info = client.get_raw_transaction_info(&tx.compute_txid(), None)?;
            assert_eq!(info.confirmations, Some(1), "{}", tx.compute_txid());
        }
        Ok(())
    }

    // Needs the regtest node of `testenv`, as the test above.
    #[tokio::test(flavor = "multi_thread")]
    #[expect(
        clippy::too_many_lines,
        reason = "one regtest scenario, read top to bottom"
    )]
    async fn a_bump_gets_a_warning_package_evicted_from_the_mempool_confirmed_on_regtest()
    -> anyhow::Result<()> {
        // End to end on a Bitcoin Core node: BumpFee replaces the child of the
        // package PublishWarningTx sent while it is in the mempool; then the package is evicted
        // when the mempool minimum rises past it, so it is stuck, and BumpFee above the new
        // minimum rebuilds the child from the same coin, the engine submits the package again,
        // and both confirm in the next block.
        use bdk_bitcoind_rpc::bitcoincore_rpc::RpcApi as _;
        use bdk_wallet::bitcoin::Amount;
        use protocol::fees::FEE_RATE_FLOOR;

        use crate::chain_backend::CoreRpcChain;
        use crate::protocol::trade_tests::{
            blocks_until_accepted, fill_mempool_above, mine_exactly, tip_of,
            trade_with_a_confirmed_deposit_at,
        };
        let _watchdog = testenv::procs::Watchdog::for_test(NODE_TEST_BOUND);

        let mut config = testenv::Config::default();
        config.bitcoind.args.extend([
            "-maxmempool=5",
            "-datacarriersize=100000",
            "-minrelaytxfee=0.00001",
        ]);
        let mut env = testenv::TestEnv::new_with_conf(config)?;
        env.mine_blocks(300)?;
        let (trade, _) = trade_with_a_confirmed_deposit_at(&mut env, FEE_RATE_FLOOR)?;
        let seller = trade.seller;
        let own = seller.model.my_warning_tx()?;
        blocks_until_accepted(&mut env, &own.tx)?;
        let client = env.bitcoin_core_rpc_client()?;
        fill_mempool_above(&client, own.fee / own.tx.weight())?;

        let core = Arc::new(CoreRpcChain::new(Arc::new(env.bitcoin_core_rpc_client()?)));
        let outbox = Arc::new(MemoryOutbox::default());
        let engine = Arc::new(ChainEngine::new(
            Arc::clone(&core) as _,
            core as _,
            Arc::clone(&outbox) as _,
            0,
        ));
        engine.track(seller.model.trade_id(), seller.model.tracked_trade(0)?);
        let trade_models = Arc::new(TradeModelMemoryStore::default());
        assert!(trade_models.add_trade_model(seller.model));
        ChainDriver {
            engine: Arc::clone(&engine),
            trade_models: Arc::clone(&trade_models),
            trade_wallet: None,
            durable: Arc::default(),
            fee_estimator: Arc::default(),
            memory: crate::chain_driver::DriverMemory::default(),
        }
        .sync_once()
        .await?;
        let musig = MusigImpl {
            trade_models,
            steps: Arc::default(),
            trade_wallet: Some(Arc::new(TestTradeWallet::new(seller.wallet))),
            chain_engine: Some(engine),
            durable: Arc::default(),
            fee_estimator: Arc::default(),
            setup_starts: Arc::default(),
            wait_limit: WaitLimit::default(),
        };
        let response = musig
            .publish_warning_tx(publish_warning())
            .await?
            .into_inner();
        let warning: Transaction = consensus::deserialize(&response.warning_tx)?;
        let first: Transaction =
            consensus::deserialize(response.cpfp_child_tx.as_deref().expect("a child"))?;
        let coin = first.input[1].previous_output;
        let coin_value =
            client.get_raw_transaction(&coin.txid, None)?.output[coin.vout as usize].value;
        let anchor_value = warning.output[first.input[0].previous_output.vout as usize].value;
        let first_fee = anchor_value + coin_value - first.output[0].value;
        let package_rate = (own.fee + first_fee) / (warning.weight() + first.weight());

        // Below the market while in the mempool: a higher target replaces the child there
        // (BIP 125), from the same coin, and the parent stays.
        let replacing = musig
            .bump_fee(bump(TxKind::Warning, package_rate.to_sat_per_kwu() * 2))
            .await?
            .into_inner();
        let second: Transaction =
            consensus::deserialize(replacing.cpfp_child_tx.as_deref().expect("a child"))?;
        assert_eq!(
            second.input[1].previous_output, coin,
            "the coin of the first child"
        );
        let in_mempool = client.get_raw_mempool()?;
        assert!(in_mempool.contains(&warning.compute_txid()));
        assert!(
            in_mempool.contains(&second.compute_txid()),
            "the replacement"
        );
        assert!(!in_mempool.contains(&first.compute_txid()), "replaced");
        let second_fee = anchor_value + coin_value - second.output[0].value;
        let package_rate = (own.fee + second_fee) / (warning.weight() + second.weight());

        // Again: the node takes a replacement of the replacement only if it pays what BIP 125
        // asks over the second child, not over the first.
        let replacing = musig
            .bump_fee(bump(TxKind::Warning, package_rate.to_sat_per_kwu() * 2))
            .await?
            .into_inner();
        let third: Transaction =
            consensus::deserialize(replacing.cpfp_child_tx.as_deref().expect("a child"))?;
        assert_eq!(third.input[1].previous_output, coin);
        let in_mempool = client.get_raw_mempool()?;
        assert!(in_mempool.contains(&warning.compute_txid()));
        assert!(
            in_mempool.contains(&third.compute_txid()),
            "the second replacement"
        );
        assert!(!in_mempool.contains(&second.compute_txid()), "replaced");
        let second = third;
        let second_fee = anchor_value + coin_value - second.output[0].value;
        let package_rate = (own.fee + second_fee) / (warning.weight() + second.weight());

        // A second wave until the minimum is 2 sat/vB above the package, so that a tx paying
        // more than the package was evicted (the minimum is the evicted rate plus 1 sat/vB): the
        // node evicted the package first, so it is stuck.
        let floor = fill_mempool_above(&client, kwu(package_rate.to_sat_per_kwu() + 500))?;
        let in_mempool = client.get_raw_mempool()?;
        assert!(!in_mempool.contains(&warning.compute_txid()), "evicted");
        let target = floor.to_sat_per_kwu() * 3 / 2;
        let bumped = musig
            .bump_fee(bump(TxKind::Warning, target))
            .await?
            .into_inner();
        assert_eq!(bumped.parent_tx, response.warning_tx);
        let child: Transaction =
            consensus::deserialize(bumped.cpfp_child_tx.as_deref().expect("a child"))?;
        assert_eq!(
            child.input[1].previous_output, coin,
            "the coin of the first child"
        );
        assert!(
            child.output[0].value < second.output[0].value,
            "a higher fee"
        );
        let child_fee: Amount = anchor_value + coin_value - child.output[0].value;
        let vsize = (warning.vsize() + child.vsize()) as u64;
        assert!(own.fee + child_fee >= kwu(target).fee_vb(vsize).expect("no overflow"));
        let in_mempool = client.get_raw_mempool()?;
        for tx in [&warning, &child] {
            assert!(
                in_mempool.contains(&tx.compute_txid()),
                "{}",
                tx.compute_txid()
            );
        }
        let tip = tip_of(&env)?;
        assert_eq!(mine_exactly(&env, &[&warning, &child])?, tip + 1);
        for tx in [&warning, &child] {
            let info = client.get_raw_transaction_info(&tx.compute_txid(), None)?;
            assert_eq!(info.confirmations, Some(1), "{}", tx.compute_txid());
        }
        Ok(())
    }

    /// The seller's daemon of `trade` without a chain engine, and its trade wallet.
    fn seller_without_an_engine(
        seller: crate::protocol::trade_tests::Trader,
    ) -> (MusigImpl, Arc<TestTradeWallet>) {
        let trade_models = Arc::new(TradeModelMemoryStore::default());
        assert!(trade_models.add_trade_model(seller.model));
        let wallet = Arc::new(TestTradeWallet::new(seller.wallet));
        let musig = MusigImpl {
            trade_models,
            steps: Arc::default(),
            trade_wallet: Some(Arc::clone(&wallet) as _),
            chain_engine: None,
            durable: Arc::default(),
            fee_estimator: Arc::default(),
            setup_starts: Arc::default(),
            wait_limit: WaitLimit::default(),
        };
        (musig, wallet)
    }

    #[tokio::test]
    async fn without_an_engine_a_forced_close_publishes_the_swap_tx_on_every_call() {
        // ADR-0005 D8: the engine is optional. Without one nothing resubmits a closing
        // tx, so each CloseTrade publishes it through the trade wallet, and the client retries
        // one whose outcome is unknown.
        let mut trade = crate::protocol::trade_tests::trade_with_signed_swap_tx().unwrap();
        trade.seller.model.set_seller_ready_to_release().unwrap();
        let (musig, wallet) = seller_without_an_engine(trade.seller);
        musig
            .close_trade(forced_close())
            .await
            .expect_err("the first publish has an unknown outcome");
        let signed_swap_tx = musig
            .trade_model("SellerAsTaker")
            .unwrap()
            .lock()
            .unwrap()
            .signed_swap_tx()
            .unwrap()
            .clone();
        assert!(
            musig
                .trade_model("SellerAsTaker")
                .unwrap()
                .lock()
                .unwrap()
                .is_closed()
        );
        let retried = musig
            .close_trade(forced_close())
            .await
            .unwrap()
            .into_inner();
        let swap_tx: Transaction =
            consensus::deserialize(&retried.swap_tx.expect("the Swap Tx")).unwrap();
        // The whole tx, witness included: a retry sends the stored signed tx, not a new one.
        assert_eq!(swap_tx, signed_swap_tx);
        assert_eq!(wallet.published(), vec![swap_tx.clone(), swap_tx]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_trade_loaded_outside_the_margins_refuses_its_steps_on_every_retry()
    -> anyhow::Result<()> {
        // INV-0004-16 from the store to the RPC: a record whose claim lock misses this binary's
        // margins loads degraded, and the daemon over that store refuses its next step with
        // TRADE_DEGRADED. A retry is refused too: no step of this run completed, so none replays.
        use protocol::timelocks::{NetworkProfile, TimelockParams, TimingPolicy};

        use crate::durable_trades::tests::StoreWallet;
        use crate::protocol::trade_tests::{TestWallet, Trade};

        let short = NetworkProfile {
            timelocks: TimelockParams {
                warning: 5,
                redirect: 1,
                claim: 3,
            },
            timing: TimingPolicy {
                swap_margin: 2,
                g_wait: 1,
                response_margin: 1,
                message_grace: 1,
            },
        };
        let dir = tempfile::tempdir()?;
        let trade = Trade::set_up_with_profile(true, short)?;
        let seller_id = trade.seller.model.trade_id().to_owned();
        let wallet = Arc::new(StoreWallet::new(TestWallet::funded(9)));
        let first = MusigImpl::with_trade_wallet(Arc::clone(&wallet) as _)
            .with_trade_store(dir.path().to_path_buf(), Arc::default());
        first.trades_ready().await?;
        first.durable.commit(&trade.seller.model)?;
        drop(first);

        let musig = MusigImpl::with_trade_wallet(wallet as _)
            .with_trade_store(dir.path().to_path_buf(), Arc::default());
        musig.trades_ready().await?;
        assert!(musig.trade_model(&seller_id).is_ok(), "loaded");
        for _ in 0..2 {
            let refused = musig
                .get_nonce_shares(Request::new(NonceSharesRequest {
                    trade_id: seller_id.clone(),
                    ..NonceSharesRequest::default()
                }))
                .await
                .expect_err("degraded");
            assert_eq!(reason_of(&refused), Reason::TradeDegraded, "{refused}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_degraded_seller_still_force_closes_with_its_stored_swap_tx() {
        // ADR-0004 D3: a degraded trade signs nothing anew, but the seller's keyless forced
        // close only queues the stored Swap Tx, its share having left at F, so it is the one
        // step a degraded seller is served; a close that brings the buyer's share is refused.
        let mut trade = crate::protocol::trade_tests::trade_with_signed_swap_tx().unwrap();
        trade.seller.model.set_seller_ready_to_release().unwrap();
        let (musig, wallet) = seller_without_an_engine(trade.seller);
        musig.durable.mark_degraded_for_test("SellerAsTaker");
        let refused = musig
            .close_trade(Request::new(CloseTradeRequest {
                trade_id: "SellerAsTaker".to_owned(),
                my_output_peers_prv_key_share: Some(vec![1; 32]),
                ..CloseTradeRequest::default()
            }))
            .await
            .expect_err("a share to take is a new step");
        assert_eq!(reason_of(&refused), Reason::TradeDegraded, "{refused}");
        // The first publish has an unknown outcome on this wallet; the trade closed anyway.
        let first = musig
            .close_trade(forced_close())
            .await
            .expect_err("unknown outcome");
        assert_ne!(reason_of(&first), Reason::TradeDegraded, "{first}");
        let model = musig.trade_model("SellerAsTaker").unwrap();
        assert_eq!(
            model.lock().unwrap().state(),
            TradeState::TradeClosed(ClosureType::Forced)
        );
        let signed_swap_tx = model.lock().unwrap().signed_swap_tx().unwrap().clone();
        let retried = musig
            .close_trade(forced_close())
            .await
            .unwrap()
            .into_inner();
        let swap_tx: Transaction =
            consensus::deserialize(&retried.swap_tx.expect("the Swap Tx")).unwrap();
        assert_eq!(swap_tx, signed_swap_tx, "the stored tx, not a new one");
        assert_eq!(wallet.published(), vec![swap_tx.clone(), swap_tx]);
    }

    /// A trade in `Deposit` on two daemons without a chain engine, the buyer's first, each with
    /// its trade wallet and trade id.
    fn custom_payout_daemons() -> [(MusigImpl, Arc<TestTradeWallet>, String); 2] {
        let trade = crate::protocol::trade_tests::Trade::set_up(true).unwrap();
        let daemon = |trader: crate::protocol::trade_tests::Trader| {
            let trade_id = trader.model.trade_id().to_owned();
            let (musig, wallet) = seller_without_an_engine(trader);
            (musig, wallet, trade_id)
        };
        [daemon(trade.buyer), daemon(trade.seller)]
    }

    /// `musig` after a restart without a chain engine: its trade from the encoded record, an empty
    /// step store, and a wallet without the trade's keys whose sends succeed.
    fn restarted(musig: &MusigImpl, trade_id: &str) -> (MusigImpl, Arc<TestTradeWallet>) {
        use crate::protocol::trade_tests::TestWallet;
        let record = musig
            .trade_model(trade_id)
            .unwrap()
            .lock()
            .unwrap()
            .encode_record();
        let trade_models = Arc::new(TradeModelMemoryStore::default());
        assert!(trade_models.add_trade_model(TradeModel::decode_record(&record).unwrap()));
        let wallet = Arc::new(TestTradeWallet {
            failed: std::sync::atomic::AtomicBool::new(true),
            ..TestTradeWallet::new(TestWallet::funded(7))
        });
        let restarted = MusigImpl {
            trade_models,
            steps: Arc::default(),
            trade_wallet: Some(Arc::clone(&wallet) as _),
            chain_engine: None,
            durable: Arc::default(),
            fee_estimator: Arc::default(),
            setup_starts: Arc::default(),
            wait_limit: WaitLimit::default(),
        };
        (restarted, wallet)
    }

    #[tokio::test]
    async fn sign_swap_tx_releases_no_f_once_the_seller_signed_a_custom_payout() {
        // The SignSwapTx contract: a seller with the buyer's Swap Tx signature that then
        // signed a custom payout gets ILLEGAL_STATE, permanent, for sellerReadyToRelease, and no
        // key share; the trade stays CustomPayoutSigned, also on a repeat.
        let mut trade = crate::protocol::trade_tests::Trade::set_up(true).unwrap();
        trade.release_swap_partial_signature().unwrap();
        let seller = &mut trade.seller;
        seller
            .model
            .sign_custom_payout(Amount::from_sat(100_000), kwu(1_000), &mut seller.wallet)
            .unwrap();
        let trade_id = trade.seller.model.trade_id().to_owned();
        let (musig, _) = seller_without_an_engine(trade.seller);
        for call in ["first", "repeat"] {
            let refused = musig
                .sign_swap_tx(Request::new(SwapTxSignatureRequest {
                    trade_id: trade_id.clone(),
                    seller_ready_to_release: true,
                    ..SwapTxSignatureRequest::default()
                }))
                .await
                .expect_err(call);
            assert_eq!(
                refusal(&refused),
                (Reason::IllegalState, Outcome::NotAppliedPermanent, None),
                "{call}: {refused}"
            );
            assert_eq!(
                trade_state(&musig, &trade_id),
                TradeState::CustomPayoutSigned,
                "{call}"
            );
        }
    }

    #[tokio::test]
    async fn a_custom_close_whose_queue_fails_sends_nothing_and_stays_signed() {
        // ADR-0006 D5, ADR-0005 D8: the signed tx is queued before it is sent, so a queue that
        // fails sends nothing and leaves the trade in CustomPayoutSigned; the retry queues the tx
        // once, sends it and closes.
        let [(buyer, _, buyer_id), (mut seller, seller_wallet, seller_id)] =
            custom_payout_daemons();
        let request = |id: &str| custom_payout_request(id, 100_000, 1_000);
        let from_buyer = buyer
            .sign_custom_payout_tx(request(&buyer_id))
            .await
            .unwrap()
            .into_inner();
        seller
            .sign_custom_payout_tx(request(&seller_id))
            .await
            .unwrap();
        let chain = Arc::new(chain::mock::MockChain::new());
        let outbox = Arc::new(FlakyOutbox::default());
        seller.chain_engine = Some(Arc::new(ChainEngine::new(
            Arc::clone(&chain) as _,
            Arc::clone(&chain) as _,
            Arc::clone(&outbox) as _,
            0,
        )));
        outbox
            .failing
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let failed = seller
            .custom_close_trade(custom_close(&seller_id, &from_buyer.psbt))
            .await
            .expect_err("the queue fails");
        assert_eq!(reason_of(&failed), Reason::StoreFailure, "{failed}");
        assert_eq!(
            trade_state(&seller, &seller_id),
            TradeState::CustomPayoutSigned
        );
        assert_eq!(seller_wallet.published(), vec![], "nothing sent");
        assert_eq!(outbox.entries(), vec![]);

        outbox
            .failing
            .store(false, std::sync::atomic::Ordering::SeqCst);
        // The queue failed before anything was sent, so this is the wallet's first send, whose
        // outcome is unknown on this test wallet: the trade stays signed, and the retry closes.
        let unknown = seller
            .custom_close_trade(custom_close(&seller_id, &from_buyer.psbt))
            .await
            .expect_err("the first send has an unknown outcome");
        assert_eq!(reason_of(&unknown), Reason::BroadcastFailed, "{unknown}");
        assert_eq!(
            trade_state(&seller, &seller_id),
            TradeState::CustomPayoutSigned
        );
        let closed = seller
            .custom_close_trade(custom_close(&seller_id, &from_buyer.psbt))
            .await
            .unwrap();
        let tx: Transaction =
            consensus::deserialize(&closed.into_inner().custom_payout_tx).unwrap();
        assert_eq!(outbox.entries().len(), 1, "queued once");
        assert_eq!(outbox.entries()[0].txid(), tx.compute_txid());
        assert_eq!(
            trade_state(&seller, &seller_id),
            TradeState::TradeClosed(ClosureType::Custom)
        );
    }

    #[tokio::test]
    async fn a_custom_payout_step_whose_commit_fails_changes_nothing_and_is_retried()
    -> anyhow::Result<()> {
        // ADR-0006 D4 and D5 with ADR-0004 D3: a signature whose commit fails is not returned and
        // leaves the trade in Deposit; a custom close whose commit of the signed tx fails stores
        // no tx, queues and sends nothing (the commit comes first) and leaves CustomPayoutSigned.
        // Each retry goes through, the close also after a restart over the same store.
        use crate::durable_trades::tests::StoreWallet;
        use crate::protocol::trade_tests::{TestWallet, Trade};

        let dir = tempfile::tempdir()?;
        let mut trade = Trade::set_up(true)?;
        let buyer = &mut trade.buyer;
        let (amount, rate) = (Amount::from_sat(100_000), FeeRate::from_sat_per_kwu(1_000));
        buyer
            .model
            .sign_custom_payout(amount, rate, &mut buyer.wallet)?;
        let buyers_psbt = buyer.model.custom_payout_psbt()?.serialize();
        let seller_id = trade.seller.model.trade_id().to_owned();
        let wallet = Arc::new(StoreWallet::new(std::mem::replace(
            &mut trade.seller.wallet,
            TestWallet::funded(9),
        )));
        let daemon = || {
            MusigImpl::with_trade_wallet(Arc::clone(&wallet) as _)
                .with_trade_store(dir.path().to_path_buf(), Arc::default())
        };
        let musig = daemon();
        musig.trades_ready().await?;
        musig.durable.commit(&trade.seller.model)?;
        musig.trade_models.add_trade_model(trade.seller.model);
        let request = || custom_payout_request(&seller_id, 100_000, 1_000);

        let store = musig.durable.store().expect("open");
        store.fail_commits()?;
        let failed = musig
            .sign_custom_payout_tx(request())
            .await
            .expect_err("the commit fails");
        assert_eq!(reason_of(&failed), Reason::StoreFailure, "{failed}");
        assert_eq!(trade_state(&musig, &seller_id), TradeState::Deposit);
        assert_eq!(custom_payout_status(&musig, &seller_id).await, None);
        store.heal_commits()?;
        let signed = musig.sign_custom_payout_tx(request()).await?.into_inner();
        assert_eq!(
            trade_state(&musig, &seller_id),
            TradeState::CustomPayoutSigned
        );

        store.fail_commits()?;
        let failed = musig
            .custom_close_trade(custom_close(&seller_id, &buyers_psbt))
            .await
            .expect_err("the commit fails");
        assert_eq!(reason_of(&failed), Reason::StoreFailure, "{failed}");
        assert_eq!(
            trade_state(&musig, &seller_id),
            TradeState::CustomPayoutSigned
        );
        let status = custom_payout_status(&musig, &seller_id).await;
        assert!(status.is_some_and(|s| !s.finalized), "no signed tx stored");
        drop((store, musig));

        let musig = daemon();
        musig.trades_ready().await?;
        let replayed = musig.sign_custom_payout_tx(request()).await?.into_inner();
        assert_eq!(replayed, signed, "the committed signature, from the record");
        musig
            .custom_close_trade(custom_close(&seller_id, &buyers_psbt))
            .await?;
        assert_eq!(
            trade_state(&musig, &seller_id),
            TradeState::TradeClosed(ClosureType::Custom)
        );
        let status = custom_payout_status(&musig, &seller_id).await;
        assert!(status.is_some_and(|s| s.finalized));
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_custom_payout_signatures_sign_one_version() {
        // ADR-0006 D4, ADR-0009 D4: two overlapping requests with other values, as a client that
        // lost a response and changed its mind sends them, give one signed version; the other is
        // a conflict, whichever came first.
        let [_, (seller, _, seller_id)] = custom_payout_daemons();
        let (first, second) = tokio::join!(
            seller.sign_custom_payout_tx(custom_payout_request(&seller_id, 100_000, 1_000)),
            seller.sign_custom_payout_tx(custom_payout_request(&seller_id, 120_000, 1_000)),
        );
        let (signed, refused) = match (first, second) {
            (Ok(signed), Err(refused)) | (Err(refused), Ok(signed)) => (signed, refused),
            other => panic!("one signature and one conflict: {other:?}"),
        };
        assert_eq!(reason_of(&refused), Reason::ConflictingReplay, "{refused}");
        let stored = seller
            .trade_model(&seller_id)
            .unwrap()
            .lock()
            .unwrap()
            .custom_payout()
            .map(|(tx, ..)| tx.compute_txid().to_string());
        assert_eq!(stored, Some(signed.into_inner().tx_id));
    }

    /// Returns once `done`, which takes no longer than 30 s in a test that passes.
    async fn until(done: impl Fn() -> bool, what: &str) {
        let wait = async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let waited = tokio::time::timeout(Duration::from_secs(30), wait).await;
        assert!(waited.is_ok(), "{what}");
    }

    /// What a signing call waits for before its step runs.
    #[derive(Copy, Clone, Debug)]
    enum WaitsFor {
        Wallet,
        Trade,
        /// A thread of the blocking pool.
        Thread,
    }

    impl WaitsFor {
        const ALL: [Self; 3] = [Self::Wallet, Self::Trade, Self::Thread];

        /// Runs `test` on a runtime of its own, whose blocking pool has no thread beside the one
        /// that a [`Self::Thread`] takes away, or else one for a status read beside the step. The
        /// pool is not waited for, as a failed test may leave a step parked in it.
        fn run<F: Future<Output = ()> + Send + 'static>(self, test: impl FnOnce(Self) -> F) {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .max_blocking_threads(if matches!(self, Self::Thread) { 1 } else { 2 })
                .enable_all()
                .build()
                .unwrap();
            let outcome = runtime.block_on(runtime.spawn(test(self)));
            runtime.shutdown_background();
            outcome.unwrap();
        }

        /// Keeps what is waited for until the returned sender is dropped.
        async fn held(
            self,
            musig: &MusigImpl,
            wallet: &Arc<TestTradeWallet>,
            trade_id: &str,
        ) -> std::sync::mpsc::Sender<()> {
            let (release, released) = std::sync::mpsc::channel::<()>();
            let (started, start) = tokio::sync::oneshot::channel();
            let hold = move || {
                started.send(()).unwrap();
                released.recv().unwrap_err();
            };
            match self {
                Self::Wallet => {
                    let wallet = Arc::clone(wallet);
                    std::thread::spawn(move || {
                        let _held = wallet.wallet.blocking_lock();
                        hold();
                    });
                }
                Self::Trade => {
                    let model = musig.trade_model(trade_id).unwrap();
                    std::thread::spawn(move || {
                        let _held = model.lock().unwrap();
                        hold();
                    });
                }
                Self::Thread => drop(tokio::task::spawn_blocking(hold)),
            }
            start.await.unwrap();
            release
        }
    }

    /// A signing call whose step is parked and whose client gave it up.
    struct AbandonedCall {
        waits_for: WaitsFor,
        model: Arc<Mutex<TradeModel>>,
        idle_shares: usize,
        release: std::sync::mpsc::Sender<()>,
    }

    impl AbandonedCall {
        async fn new(
            musig: &Arc<MusigImpl>,
            wallet: &Arc<TestTradeWallet>,
            trade_id: &str,
            waits_for: WaitsFor,
            arrived: Option<Instant>,
        ) -> Self {
            let model = musig.trade_model(trade_id).unwrap();
            let idle_shares = Arc::strong_count(&model);
            let release = waits_for.held(musig, wallet, trade_id).await;
            let shares = Arc::strong_count(&model);
            let call = tokio::spawn({
                let musig = Arc::clone(musig);
                let request = custom_payout_request(trade_id, 100_000, 1_000);
                async move {
                    match arrived {
                        Some(arrived) => {
                            musig.sign_custom_payout_tx_arrived(request, arrived).await
                        }
                        None => musig.sign_custom_payout_tx(request).await,
                    }
                }
            });
            // The step takes a share of the trade along onto the blocking pool.
            let parked = || {
                assert!(!call.is_finished(), "{waits_for:?}");
                Arc::strong_count(&model) > shares
            };
            until(parked, &format!("{waits_for:?}: no step")).await;
            call.abort();
            assert!(call.await.unwrap_err().is_cancelled(), "{waits_for:?}");
            assert!(Arc::strong_count(&model) > shares, "{waits_for:?}: parked");
            Self {
                waits_for,
                model,
                idle_shares,
                release,
            }
        }

        /// Ends the wait, and returns once the step ran to its end.
        async fn released(self) {
            drop(self.release);
            let ended = || Arc::strong_count(&self.model) <= self.idle_shares;
            until(ended, &format!("{:?}: the step goes on", self.waits_for)).await;
        }
    }

    #[test]
    fn an_abandoned_signing_call_still_signs_once_it_gets_its_turn() {
        // A signing call is not stopped when its client gives up, wherever it waits. So a status
        // without the payout, read meanwhile, does not tell that the call will not sign.
        for waits_for in WaitsFor::ALL {
            waits_for.run(|waits_for| async move {
                let [(musig, wallet, id), _] = custom_payout_daemons();
                let musig = Arc::new(musig);
                let call = AbandonedCall::new(&musig, &wallet, &id, waits_for, None).await;
                // The status needs the trade and a thread itself.
                if matches!(waits_for, WaitsFor::Wallet) {
                    assert_eq!(custom_payout_status(&musig, &id).await, None);
                }
                call.released().await;
                let signed = custom_payout_status(&musig, &id).await;
                assert!(signed.is_some(), "{waits_for:?}");
            });
        }
    }

    /// The arrival of a call that is `age` old.
    fn arrived_ago(age: Duration) -> Instant {
        Instant::now().checked_sub(age).unwrap()
    }

    #[test]
    fn an_abandoned_signing_call_never_signs_past_its_limit() {
        // Wherever the call waits, also when its time was not over as the wait began. A status
        // without the payout, read from then on, stays true. A later call signs.
        for waits_for in WaitsFor::ALL {
            waits_for.run(|waits_for| async move {
                let [(musig, wallet, id), _] = custom_payout_daemons();
                // The wait for the wallet alone would end the call sooner.
                let musig = Arc::new(musig.with_wait_limit(CUSTOM_PAYOUT_SIGN_LIMIT * 2));
                let left = Duration::from_millis(500);
                let arrived = arrived_ago(CUSTOM_PAYOUT_SIGN_LIMIT.checked_sub(left).unwrap());
                let call = AbandonedCall::new(&musig, &wallet, &id, waits_for, Some(arrived)).await;
                tokio::time::sleep(left).await;
                call.released().await;
                let signed = custom_payout_status(&musig, &id).await;
                assert_eq!(signed, None, "{waits_for:?}");
                assert_eq!(
                    trade_state(&musig, &id),
                    TradeState::Deposit,
                    "{waits_for:?}"
                );
                let later = custom_payout_request(&id, 100_000, 1_000);
                musig.sign_custom_payout_tx(later).await.unwrap();
            });
        }
    }

    #[tokio::test]
    async fn a_late_custom_payout_signature_is_refused_as_not_applied_and_a_late_replay_is_not() {
        // The limit is not below the 60 s deadline of bisq2's trade calls, so no call with that
        // deadline is refused while its client still waits.
        assert_eq!(CUSTOM_PAYOUT_SIGN_LIMIT, Duration::from_secs(60));
        let [(musig, _, id), _] = custom_payout_daemons();
        let call = |musig: &Arc<MusigImpl>, age: Duration| {
            let (musig, request) = (
                Arc::clone(musig),
                custom_payout_request(&id, 100_000, 1_000),
            );
            let arrived = arrived_ago(age);
            async move { musig.sign_custom_payout_tx_arrived(request, arrived).await }
        };
        let musig = Arc::new(musig);
        let refused = call(&musig, CUSTOM_PAYOUT_SIGN_LIMIT)
            .await
            .expect_err("past its limit");
        assert_eq!(
            refusal(&refused),
            (Reason::DaemonNotReady, Outcome::NotAppliedRetryable, None),
            "{refused}"
        );
        // Of the call and not of the trade, which an earlier call may have signed in the store.
        assert_eq!(
            refused.message(),
            "the call waited too long: it signs no custom payout"
        );
        assert_eq!(trade_state(&musig, &id), TradeState::Deposit);
        assert_eq!(custom_payout_status(&musig, &id).await, None);

        let signed = call(&musig, Duration::from_secs(30)).await.unwrap();
        let signed = signed.into_inner();
        // Replayed from the stored step, and after a restart from the trade's record.
        let late = CUSTOM_PAYOUT_SIGN_LIMIT + Duration::from_secs(1);
        let replayed = call(&musig, late).await.unwrap().into_inner();
        assert_eq!(replayed, signed);
        let restarted = Arc::new(restarted(&musig, &id).0);
        let replayed = call(&restarted, late).await.unwrap().into_inner();
        assert_eq!(replayed, signed);
    }

    #[tokio::test]
    async fn a_late_custom_payout_signature_is_refused_with_a_chain_engine_too() {
        // After the checks that need one, which this call passes.
        let outbox = Arc::new(MemoryOutbox::default());
        let mut posting =
            Posting::new(Some(kwu(1_000)), Amount::ZERO, DepositAt::Buried(0), outbox).await;
        let musig = posting.daemon();
        let call = |age| {
            let request = custom_payout_request(&posting.trade_id, 100_000, 1_001);
            musig.sign_custom_payout_tx_arrived(request, arrived_ago(age))
        };
        let refused = call(CUSTOM_PAYOUT_SIGN_LIMIT).await.expect_err("too late");
        assert_eq!(
            refusal(&refused),
            (Reason::DaemonNotReady, Outcome::NotAppliedRetryable, None),
            "{refused}"
        );
        assert_eq!(state_of(&musig), TradeState::Deposit);
        call(Duration::from_secs(30)).await.unwrap();
        assert_eq!(state_of(&musig), TradeState::CustomPayoutSigned);
    }

    /// A client of `musig` on the server of musigd (without its token check).
    async fn served(
        musig: &Arc<MusigImpl>,
    ) -> (
        crate::pb::musigrpc::musig_client::MusigClient<tonic::transport::Channel>,
        JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = crate::daemon::server_builder(
            crate::daemon::KEEPALIVE_INTERVAL,
            crate::daemon::KEEPALIVE_TIMEOUT,
        )
        .add_service(MusigServer::from_arc(Arc::clone(musig)))
        .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener));
        let server = tokio::spawn(async move { server.await.unwrap() });
        let client =
            crate::pb::musigrpc::musig_client::MusigClient::connect(format!("http://{addr}"))
                .await
                .unwrap();
        (client, server)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_served_signing_call_never_signs_60_s_after_its_arrival() {
        // The arrival and the limit of the service itself, on the server of musigd (without its
        // token check): the client's deadline ends the call, which gets the trade after 60 s. It
        // waits for that and not for the wallet, so that a shorter limit of the wait for the
        // wallet would not end it first.
        let [(musig, wallet, id), _] = custom_payout_daemons();
        let musig = Arc::new(musig);
        let (mut client, server) = served(&musig).await;
        let model = musig.trade_model(&id).unwrap();
        let idle_shares = Arc::strong_count(&model);
        let release = WaitsFor::Trade.held(&musig, &wallet, &id).await;
        let held_shares = Arc::strong_count(&model);
        let mut request = custom_payout_request(&id, 100_000, 1_000);
        request.set_timeout(Duration::from_millis(500));
        client.sign_custom_payout_tx(request).await.unwrap_err();
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(Arc::strong_count(&model) > held_shares, "parked");
        drop(release);
        until(|| Arc::strong_count(&model) <= idle_shares, "a step").await;
        assert_eq!(custom_payout_status(&musig, &id).await, None);
        let later = custom_payout_request(&id, 100_000, 1_000);
        client.sign_custom_payout_tx(later).await.unwrap();
        server.abort();
    }

    /// A limit of the wait for the wallet that a test can wait for.
    const SHORT_WAIT: Duration = Duration::from_millis(200);

    /// Longer than any wait of a call that ends.
    const NO_END: Duration = Duration::from_secs(10);

    fn busy_wallet(limit: Duration) -> String {
        let limit = limit.as_secs_f64();
        format!(
            "the wallet is busy with another operation and the call arrived at least {limit} s \
             ago; nothing was done"
        )
    }

    /// Checks that `outcome` is the refusal of a call whose wait for the wallet ended at `limit`.
    fn assert_refused_as_busy<T: std::fmt::Debug>(outcome: Result<T>, limit: Duration) {
        let refused = outcome.expect_err("the wallet is busy");
        assert_eq!(
            refusal(&refused),
            (Reason::DaemonNotReady, Outcome::NotAppliedRetryable, None),
            "{refused}"
        );
        assert_eq!(refused.message(), busy_wallet(limit));
    }

    /// A daemon with [`SHORT_WAIT`] that keeps its trades, and `trade_id` of `trade_models`, in
    /// `dir`.
    async fn impatient_daemon(
        dir: &std::path::Path,
        trade_models: Arc<TradeModelMemoryStore>,
        trade_id: &str,
        wallet: crate::protocol::trade_tests::TestWallet,
        chain_engine: Option<Arc<ChainEngine>>,
    ) -> (MusigImpl, Arc<crate::durable_trades::tests::StoreWallet>) {
        let wallet = Arc::new(crate::durable_trades::tests::StoreWallet::new(wallet));
        let musig = MusigImpl {
            trade_models,
            steps: Arc::default(),
            trade_wallet: Some(Arc::clone(&wallet) as _),
            chain_engine,
            durable: Arc::new(DurableTrades::in_dir(dir.to_path_buf(), Arc::default())),
            fee_estimator: Arc::default(),
            setup_starts: Arc::default(),
            wait_limit: WaitLimit(SHORT_WAIT),
        };
        musig.trades_ready().await.unwrap();
        let model = musig.trade_model(trade_id).unwrap();
        musig
            .durable
            .commit(&lock_trade_model(&model).unwrap())
            .unwrap();
        (musig, wallet)
    }

    /// What a call that is refused before its step leaves as it was. The records hold secrets, so
    /// each is kept as its hash.
    #[derive(PartialEq, Debug)]
    struct Kept {
        model: sha256::Hash,
        row: (crate::trade_store::RowStatus, u64, sha256::Hash),
        available: bool,
        coins: Vec<bdk_wallet::bitcoin::OutPoint>,
        holds: Vec<(bdk_wallet::bitcoin::OutPoint, String)>,
        completed_steps: usize,
        queued: Vec<String>,
    }

    impl Kept {
        fn of(
            musig: &MusigImpl,
            trade_id: &str,
            wallet: &crate::protocol::trade_tests::TestWallet,
        ) -> Self {
            let model = musig.trade_model(trade_id).unwrap();
            let model = sha256::Hash::hash(&lock_trade_model(&model).unwrap().encode_record());
            let row = musig
                .durable
                .store()
                .expect("an open store")
                .trade(trade_id);
            let row = row.unwrap().expect("a row");
            let engine = musig.chain_engine.as_ref();
            let queued = engine.map(|engine| engine.queued_for(trade_id));
            Self {
                model,
                row: (row.status, row.state_seq, sha256::Hash::hash(&row.record)),
                available: musig.durable.unavailable(trade_id).is_none(),
                coins: wallet.list_locked_utxos(),
                holds: wallet.reserved_utxos(),
                completed_steps: musig.steps.completed(),
                queued: queued
                    .into_iter()
                    .flatten()
                    .map(|queued| format!("{queued:?}"))
                    .collect(),
            }
        }
    }

    /// Checks that `call`, a wallet step of the trade `trade_id`, is refused at [`SHORT_WAIT`]
    /// with nothing changed while the wallet is busy, that it is a first call once the wallet is
    /// free, and that its repeat is a replay.
    async fn check_refusal_by_a_busy_wallet<Res, F>(
        musig: &MusigImpl,
        wallet: &crate::durable_trades::tests::StoreWallet,
        trade_id: &str,
        call: impl Fn() -> F,
    ) where
        Res: PartialEq + std::fmt::Debug,
        F: Future<Output = Result<Response<Res>>>,
    {
        let held = wallet.test_wallet().await;
        let before = Kept::of(musig, trade_id, &held);
        let refused = tokio::time::timeout(NO_END, call()).await;
        assert_refused_as_busy(refused.expect("the wait never ends"), SHORT_WAIT);
        assert_eq!(Kept::of(musig, trade_id, &held), before);
        drop(held);

        let served = call().await.unwrap().into_inner();
        assert_eq!(musig.steps.completed(), before.completed_steps + 1);
        assert_eq!(call().await.unwrap().into_inner(), served, "a replay");
        assert_eq!(musig.steps.completed(), before.completed_steps + 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_wallet_step_of_a_trade_is_refused_at_the_wait_limit_and_changes_nothing() {
        // INV-0009-42 for the steps of a committed trade; those of a setup are in `setups.rs`.
        let dir = tempfile::tempdir().unwrap();
        let outbox = Arc::new(MemoryOutbox::default());
        let floor = Some(kwu(10_000));
        let mut posting = Posting::new(floor, SPARE, WARNING_VALID, outbox).await;
        let (musig, wallet) = impatient_daemon(
            dir.path(),
            Arc::clone(&posting.trade_models),
            &posting.trade_id,
            *posting.wallet.take().unwrap(),
            Some(Arc::clone(&posting.engine)),
        )
        .await;
        let id = &posting.trade_id;
        check_refusal_by_a_busy_wallet(&musig, &wallet, id, || {
            musig.publish_warning_tx(publish_warning())
        })
        .await;
        let posted = musig.publish_warning_tx(publish_warning()).await;
        let posted = posted.unwrap().into_inner();
        // Out of the mock's mempool, which takes no replacement.
        for tx in [&posted.warning_tx, &posted.cpfp_child_tx.unwrap()] {
            let tx: Transaction = consensus::deserialize(tx).unwrap();
            assert!(posting.chain.evict(tx.compute_txid()));
        }
        check_refusal_by_a_busy_wallet(&musig, &wallet, id, || {
            musig.bump_fee(bump(TxKind::Warning, 20_000))
        })
        .await;

        let dir = tempfile::tempdir().unwrap();
        let mut seller = crate::protocol::trade_tests::trade_with_signed_swap_tx()
            .unwrap()
            .seller;
        seller.model.set_seller_ready_to_release().unwrap();
        let chain = Arc::new(chain::mock::MockChain::new());
        let outbox = Arc::new(MemoryOutbox::default());
        let engine = ChainEngine::new(Arc::clone(&chain) as _, chain, outbox as _, 0);
        let models = Arc::new(TradeModelMemoryStore::default());
        assert!(models.add_trade_model(seller.model));
        let id = "SellerAsTaker";
        let (musig, wallet) =
            impatient_daemon(dir.path(), models, id, seller.wallet, Some(engine.into())).await;
        check_refusal_by_a_busy_wallet(&musig, &wallet, id, || musig.close_trade(forced_close()))
            .await;

        let dir = tempfile::tempdir().unwrap();
        let buyer = crate::protocol::trade_tests::Trade::set_up(true)
            .unwrap()
            .buyer;
        let id = buyer.model.trade_id().to_owned();
        let models = Arc::new(TradeModelMemoryStore::default());
        assert!(models.add_trade_model(buyer.model));
        let (musig, wallet) = impatient_daemon(dir.path(), models, &id, buyer.wallet, None).await;
        check_refusal_by_a_busy_wallet(&musig, &wallet, &id, || {
            musig.sign_custom_payout_tx(custom_payout_request(&id, 100_000, 1_000))
        })
        .await;
    }

    #[test]
    fn abandoned_calls_behind_a_busy_wallet_give_their_threads_back_at_the_wait_limit() {
        // INV-0009-42: without the limit a busy wallet fills the pool, and no status is read.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(4)
            .enable_all()
            .build()
            .unwrap();
        let outcome = runtime.block_on(runtime.spawn(async {
            let [(musig, wallet, id), _] = custom_payout_daemons();
            let musig = Arc::new(musig.with_wait_limit(SHORT_WAIT));
            let model = musig.trade_model(&id).unwrap();
            let idle_shares = Arc::strong_count(&model);
            let held = wallet.wallet.lock().await;
            let calls: Vec<_> = (0..12)
                .map(|_| {
                    let musig = Arc::clone(&musig);
                    let request = custom_payout_request(&id, 100_000, 1_000);
                    tokio::spawn(async move { musig.sign_custom_payout_tx(request).await })
                })
                .collect();
            let all_arrived = || {
                Arc::strong_count(&model) >= idle_shares + 12
                    || calls.iter().any(JoinHandle::is_finished)
            };
            until(all_arrived, "the calls").await;
            for call in calls {
                call.abort();
            }

            let status = tokio::time::timeout(NO_END, custom_payout_status(&musig, &id)).await;
            assert_eq!(status.expect("a thread for the status"), None);
            let thread = tokio::task::spawn_blocking(|| {});
            let probe = tokio::time::timeout(NO_END, thread).await;
            probe.expect("a thread for other work").unwrap();
            until(|| Arc::strong_count(&model) <= idle_shares, "a parked call").await;
            drop(held);
            assert_eq!(trade_state(&musig, &id), TradeState::Deposit);
        }));
        runtime.shutdown_background();
        outcome.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_refusal_by_a_busy_wallet_reaches_a_client_before_its_deadline() {
        let [(musig, wallet, id), _] = custom_payout_daemons();
        let musig = Arc::new(musig.with_wait_limit(SHORT_WAIT));
        let (mut client, server) = served(&musig).await;
        let held = wallet.wallet.lock().await;
        let mut request = custom_payout_request(&id, 100_000, 1_000);
        request.set_timeout(NO_END);
        let refused = client.sign_custom_payout_tx(request).await;
        assert_refused_as_busy(refused, SHORT_WAIT);
        drop(held);
        let retry = custom_payout_request(&id, 100_000, 1_000);
        client.sign_custom_payout_tx(retry).await.unwrap();
        server.abort();
    }

    #[test]
    fn a_call_past_the_wait_limit_is_refused_only_if_it_would_wait() {
        // It got its thread after the limit, which counts from the arrival of the call.
        WaitsFor::Thread.run(|waits_for| async move {
            let [(musig, wallet, id), _] = custom_payout_daemons();
            let musig = Arc::new(musig);
            let late_call = || {
                let (musig, id) = (Arc::clone(&musig), id.clone());
                tokio::spawn(async move {
                    let request = custom_payout_request(&id, 100_000, 1_000);
                    let arrived = arrived_ago(WALLET_STEP_WAIT_LIMIT + Duration::from_secs(5));
                    musig.sign_custom_payout_tx_arrived(request, arrived).await
                })
            };
            let model = musig.trade_model(&id).unwrap();
            let shares = Arc::strong_count(&model);
            let thread = waits_for.held(&musig, &wallet, &id).await;
            let busy = wallet.wallet.lock().await;
            let call = late_call();
            until(|| Arc::strong_count(&model) > shares, "no step").await;
            drop(thread);
            let refused = tokio::time::timeout(NO_END, call).await;
            let refused = refused.expect("a late call waits").unwrap();
            assert_refused_as_busy(refused, Duration::from_secs(50));
            assert_eq!(trade_state(&musig, &id), TradeState::Deposit);
            drop(busy);

            let thread = waits_for.held(&musig, &wallet, &id).await;
            let call = late_call();
            until(|| Arc::strong_count(&model) > shares, "no step").await;
            drop(thread);
            call.await.unwrap().unwrap();
            assert_eq!(trade_state(&musig, &id), TradeState::CustomPayoutSigned);
        });
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_step_that_got_the_wallet_runs_to_its_end_past_the_wait_limit_and_replays() {
        let wallet = crate::protocol::trade_tests::TestWallet::funded(1);
        let wallet = Arc::new(TestTradeWallet::new(wallet));
        let musig = MusigImpl::with_trade_wallet(wallet).with_wait_limit(SHORT_WAIT);
        trade(&musig, "t");
        let request = || {
            Request::new(NonceSharesRequest {
                trade_id: "t".to_owned(),
                ..NonceSharesRequest::default()
            })
        };
        let answer = NonceSharesMessage {
            warning_tx_fee_bump_address: "answer".to_owned(),
            ..NonceSharesMessage::default()
        };
        let (response, arrived) = (answer.clone(), Instant::now());
        let served = musig
            .handle_musig_wallet_request(
                request(),
                musig.wait_limit.after(arrived),
                move |_, _, _| {
                    std::thread::sleep((SHORT_WAIT * 2).saturating_sub(arrived.elapsed()));
                    Ok(response)
                },
            )
            .await
            .unwrap();
        assert!(arrived.elapsed() >= SHORT_WAIT * 2, "past the limit");
        assert_eq!(served.into_inner(), answer);
        let replayed = musig
            .handle_musig_wallet_request(
                request(),
                musig.wait_limit.after(Instant::now()),
                |_, _, _| -> Result<NonceSharesMessage> { panic!("a completed step runs once") },
            )
            .await
            .unwrap();
        assert_eq!(replayed.into_inner(), answer);
    }

    #[test]
    fn an_abandoned_signing_call_stops_to_wait_for_the_wallet_at_the_shorter_limit() {
        // Below the 60 s deadline of bisq2's calls, with a margin for the answer.
        assert_eq!(WALLET_STEP_WAIT_LIMIT, Duration::from_secs(50));
        WaitsFor::Wallet.run(|waits_for| async move {
            let [(musig, wallet, id), _] = custom_payout_daemons();
            let musig = Arc::new(musig);
            let model = musig.trade_model(&id).unwrap();
            let idle_shares = Arc::strong_count(&model);
            let release = waits_for.held(&musig, &wallet, &id).await;
            let left = Duration::from_millis(500);
            let arrived = arrived_ago(WALLET_STEP_WAIT_LIMIT.checked_sub(left).unwrap());
            let call = tokio::spawn({
                let (musig, id) = (Arc::clone(&musig), id.clone());
                let request = custom_payout_request(&id, 100_000, 1_000);
                async move { musig.sign_custom_payout_tx_arrived(request, arrived).await }
            });
            // A slow machine can see its step only once its time is over.
            let parked = || Arc::strong_count(&model) > idle_shares || call.is_finished();
            until(parked, "no step").await;
            call.abort();
            match call.await {
                Ok(outcome) => assert_refused_as_busy(outcome, WALLET_STEP_WAIT_LIMIT),
                Err(e) => assert!(e.is_cancelled(), "{e}"),
            }
            let ended = || Arc::strong_count(&model) <= idle_shares;
            until(ended, "the step waits for a busy wallet").await;
            assert!(wallet.wallet.try_lock().is_err(), "still busy");
            drop(release);
            assert_eq!(custom_payout_status(&musig, &id).await, None);
            let later = custom_payout_request(&id, 100_000, 1_000);
            musig.sign_custom_payout_tx(later).await.unwrap();
        });
    }

    #[test]
    fn a_shutdown_ends_a_step_that_waits_for_the_wallet_and_poisons_no_trade() {
        let [(musig, wallet, id), _] = custom_payout_daemons();
        let musig = Arc::new(musig);
        let model = musig.trade_model(&id).unwrap();
        let idle_shares = Arc::strong_count(&model);
        let parked = async {
            let release = WaitsFor::Wallet.held(&musig, &wallet, &id).await;
            let shares = Arc::strong_count(&model);
            tokio::spawn({
                let (musig, id) = (Arc::clone(&musig), id.clone());
                async move {
                    let request = custom_payout_request(&id, 100_000, 1_000);
                    musig.sign_custom_payout_tx(request).await.map(drop)
                }
            });
            until(|| Arc::strong_count(&model) > shares, "no step").await;
            release
        };
        // The shutdown ends the step, with the wallet still held, and not the limit of its wait.
        assert!(NO_END < WALLET_STEP_WAIT_LIMIT);
        let start = Instant::now();
        let release = crate::lifecycle::block_on_bounded(parked, SHORT_WAIT).unwrap();
        while Arc::strong_count(&model) > idle_shares && start.elapsed() < NO_END {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(Arc::strong_count(&model) <= idle_shares, "a parked step");
        assert!(wallet.wallet.try_lock().is_err(), "still busy");
        drop(release);
        assert!(!model.is_poisoned());
        assert_eq!(
            lock_trade_model(&model).unwrap().state(),
            TradeState::Deposit
        );
    }

    /// A daemon that keeps its trades in `dir` and committed `trader`'s, and what it starts from.
    async fn storing_daemon(
        dir: PathBuf,
        trader: Box<crate::protocol::trade_tests::Trader>,
    ) -> (MusigImpl, impl Fn() -> MusigImpl, String) {
        let wallet = Arc::new(crate::durable_trades::tests::StoreWallet::new(
            trader.wallet,
        ));
        let start = move || {
            MusigImpl::with_trade_wallet(Arc::clone(&wallet) as _)
                .with_trade_store(dir.clone(), Arc::default())
        };
        let musig = start();
        musig.trades_ready().await.unwrap();
        musig.durable.commit(&trader.model).unwrap();
        let trade_id = trader.model.trade_id().to_owned();
        assert!(musig.trade_models.add_trade_model(trader.model));
        (musig, start, trade_id)
    }

    async fn trade_status(musig: &MusigImpl, trade_id: &str) -> TradeStatus {
        musig
            .get_trade_status(Request::new(GetTradeStatusRequest {
                trade_id: trade_id.to_owned(),
            }))
            .await
            .unwrap()
            .into_inner()
    }

    /// Runs `sql` on the trade store of `musig`.
    fn in_store(musig: &MusigImpl, sql: &str) {
        let store = musig.durable.store().expect("open");
        store.execute_for_test(sql).unwrap();
    }

    /// Leaves the row of every trade as a commit does that the daemon does not know of.
    const MOVE_ROW: &str = "UPDATE trades SET state_seq = state_seq + 1";

    #[tokio::test]
    async fn a_setup_call_repeated_in_buyer_ready_to_release_after_a_restart_gets_the_setup_answer()
    {
        // With no stored response the answer is made again from the trade, whose state has moved
        // on. The buyer's Swap Tx partial signature still goes out in the release call only.
        use crate::pb::musigrpc::ReceiverAddressAndAmount;
        use crate::protocol::trade_tests::{Trade, receivers};

        let mut trade = Trade::new(true).unwrap();
        let nonce_shares = trade.exchange_nonce_shares().unwrap();
        let sellers_nonce_shares = nonce_shares[1].clone();
        let signatures = trade.exchange_partial_signatures(nonce_shares).unwrap();
        let buyers_first = signatures[0].clone();
        let sellers_sighash = signatures[1].swap_tx_input_sighash.clone();
        trade.sign_deposit_txs(signatures).unwrap();
        trade.release_swap_partial_signature().unwrap();
        let redirection_receivers = receivers(sellers_nonce_shares.redirection_amount_msat)
            .into_iter()
            .map(|r| ReceiverAddressAndAmount {
                address: r.address.to_string(),
                amount: r.amount.to_sat(),
            })
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let (musig, _, id) = storing_daemon(dir.path().into(), Box::new(trade.buyer)).await;

        let again = musig
            .get_partial_signatures(Request::new(PartialSignaturesRequest {
                trade_id: id.clone(),
                peers_nonce_shares: Some(sellers_nonce_shares),
                redirection_receivers,
                buyer_ready_to_release: false,
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(again.swap_tx_input_partial_signature, None);
        assert_eq!(
            again,
            PartialSignaturesMessage {
                contractual_tx_ids: None,
                swap_tx_input_sighash: sellers_sighash,
                ..buyers_first
            }
        );
        let released = musig
            .get_partial_signatures(release_request(&id))
            .await
            .unwrap()
            .into_inner();
        assert!(released.swap_tx_input_partial_signature.is_some());
    }

    #[tokio::test]
    async fn a_setup_call_repeated_by_the_seller_after_a_restart_keeps_its_swap_tx_signature() {
        // Only the buyer's Swap Tx partial signature waits for the release; the seller's goes out
        // in every setup answer, a repeated one included.
        use crate::pb::musigrpc::ReceiverAddressAndAmount;
        use crate::protocol::trade_tests::{Trade, receivers};

        let mut trade = Trade::new(true).unwrap();
        let nonce_shares = trade.exchange_nonce_shares().unwrap();
        let buyers_nonce_shares = nonce_shares[0].clone();
        let signatures = trade.exchange_partial_signatures(nonce_shares).unwrap();
        let sellers_first = signatures[1].swap_tx_input_partial_signature.clone();
        assert!(sellers_first.is_some());
        trade.sign_deposit_txs(signatures).unwrap();
        trade.release_swap_partial_signature().unwrap();
        let redirection_receivers = receivers(buyers_nonce_shares.redirection_amount_msat)
            .into_iter()
            .map(|r| ReceiverAddressAndAmount {
                address: r.address.to_string(),
                amount: r.amount.to_sat(),
            })
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let (musig, _, id) = storing_daemon(dir.path().into(), Box::new(trade.seller)).await;

        let again = musig
            .get_partial_signatures(Request::new(PartialSignaturesRequest {
                trade_id: id,
                peers_nonce_shares: Some(buyers_nonce_shares),
                redirection_receivers,
                buyer_ready_to_release: false,
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(again.swap_tx_input_partial_signature, sellers_first);
    }

    #[tokio::test]
    async fn a_trade_that_may_still_sign_a_payout_is_unsettled_while_its_row_is_not_the_known_one()
    {
        use crate::protocol::trade_tests::Trade;

        for state in ["Deposit", "BuyerReadyToRelease"] {
            let mut trade = Trade::set_up(true).unwrap();
            if state == "BuyerReadyToRelease" {
                trade.release_swap_partial_signature().unwrap();
            }
            for trader in [Box::new(trade.buyer), Box::new(trade.seller)] {
                let dir = tempfile::tempdir().unwrap();
                let (musig, _, id) = storing_daemon(dir.path().into(), trader).await;
                in_store(
                    &musig,
                    "CREATE TEMP TABLE kept AS SELECT * FROM main.trades",
                );
                let live = trade_status(&musig, &id).await;
                assert_eq!((&*live.status, &*live.state), ("live", state));
                for change in [
                    MOVE_ROW,
                    "UPDATE trades SET record = x'00'",
                    "UPDATE trades SET status = 'aborted'",
                    "UPDATE trades SET status = 'unreadable'",
                    "DELETE FROM trades",
                ] {
                    in_store(&musig, change);
                    let unsettled = TradeStatus {
                        status: "unsettled".to_owned(),
                        ..live.clone()
                    };
                    assert_eq!(trade_status(&musig, &id).await, unsettled, "{change}");
                    in_store(
                        &musig,
                        "DELETE FROM main.trades; INSERT INTO main.trades SELECT * FROM kept",
                    );
                    assert_eq!(trade_status(&musig, &id).await, live, "after {change}");
                }
            }
        }
    }

    #[tokio::test]
    async fn an_unsettled_trade_keeps_its_deposit_timeout() {
        // A client ends the trade by it. With a chain engine, as without one it is always empty.
        let outbox = Arc::new(MemoryOutbox::default());
        let mut posting = Posting::new(None, Amount::ZERO, DepositAt::Unconfirmed, outbox).await;
        let id = posting.trade_id.clone();
        let model = posting.trade_models.get_trade_model(&id).unwrap();
        let start = posting.chain.tip().height;
        let own_input = {
            let mut model = model.lock().unwrap();
            model.set_deposit_clock_for_test(Some(start));
            model.my_deposit_inputs().unwrap()[0]
        };
        let dir = tempfile::tempdir().unwrap();
        let durable = Arc::new(DurableTrades::in_dir(dir.path().into(), Arc::default()));
        let wallet = crate::durable_trades::tests::StoreWallet::new(
            crate::protocol::trade_tests::TestWallet::funded(0),
        );
        let loaded = TradeModelMemoryStore::default();
        durable.open(&loaded, &wallet).await.unwrap();
        durable.commit(&model.lock().unwrap()).unwrap();
        let musig = MusigImpl {
            durable,
            ..posting.daemon()
        };
        let reclaim = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![bdk_wallet::bitcoin::TxIn {
                previous_output: own_input,
                ..Default::default()
            }],
            output: vec![],
        };
        posting.chain.mine_with(vec![reclaim]);
        for (blocks, timeout) in [
            (0, "RECLAIMING"),
            (protocol::chain_watch::FINAL_DEPTH - 1, "RECLAIMED"),
        ] {
            posting.chain.mine_blocks(blocks);
            posting.engine.sync(&NoSwapTx).await.unwrap();
            let live = trade_status(&musig, &id).await;
            assert_eq!((&*live.status, &*live.deposit_timeout), ("live", timeout));
            assert_ne!(live.deposit_deadline, 0);
            in_store(&musig, MOVE_ROW);
            let unsettled = TradeStatus {
                status: "unsettled".to_owned(),
                ..live
            };
            assert_eq!(trade_status(&musig, &id).await, unsettled);
            in_store(&musig, "UPDATE trades SET state_seq = 1");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_trade_stays_unsettled_after_its_answer_to_a_warning_whose_fact_is_refused() {
        use crate::protocol::trade_tests::{Trade, deposit_of, driven_in, stale_rows};

        let trade = Trade::set_up(true).unwrap();
        let warning = trade.seller.model.my_warning_tx().unwrap().tx;
        let redirect = trade.buyer.model.my_redirect_tx().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let deposit = deposit_of(&trade).unwrap();
        let id = trade.buyer.model.trade_id().to_owned();
        let d = driven_in(trade.buyer, &deposit, dir.path()).unwrap();
        let d = stale_rows::committed(d).await.unwrap();
        let musig = MusigImpl {
            trade_models: Arc::clone(&d.driver.trade_models),
            trade_wallet: d.driver.trade_wallet.clone(),
            chain_engine: Some(Arc::clone(&d.driver.engine)),
            durable: Arc::clone(&d.driver.durable),
            ..MusigImpl::default()
        };
        let live = trade_status(&musig, &id).await;
        assert_eq!((&*live.status, &*live.state), ("live", "Deposit"));
        in_store(&musig, MOVE_ROW);
        for block in [vec![warning], vec![]] {
            d.chain.mine_with(block);
            d.driver.tick(&mut 0).await;
        }
        assert!(d.driver.engine.is_queued(redirect.compute_txid()));
        let unsettled = TradeStatus {
            status: "unsettled".to_owned(),
            warning_obligations_ended: false,
            ..live
        };
        assert_eq!(trade_status(&musig, &id).await, unsettled);
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deposit_seen_in_a_block_can_be_published_again_past_its_deadline_and_settles() {
        use crate::protocol::trade_tests::{Trade, deposit_of, stale_rows};
        use crate::trade_store::FailingDirSync;

        // The taker's commit of `PublishDepositTx` failed once it was written, so the stop of the
        // deposit clock is refused at the first block. A reorg then takes the Deposit Tx out past
        // the deadline: nothing is reclaimed, and a repeat of the step is not refused. It makes the
        // record of the first call, which settles the row, as it did before that block.
        for buyer in [false, true] {
            let trade = Trade::set_up(!buyer).unwrap();
            let deposit = deposit_of(&trade).unwrap();
            let (trader, peer) = if buyer {
                (trade.buyer, trade.seller)
            } else {
                (trade.seller, trade.buyer)
            };
            let peers_psbt = peer.model.deposit_psbt().unwrap().clone();
            let id = trader.model.trade_id().to_owned();
            let dir = tempfile::tempdir().unwrap();
            let d = stale_rows::awaiting_deposit(trader, dir.path()).unwrap();
            let d = stale_rows::committed(d).await.unwrap();
            let musig = MusigImpl {
                trade_models: Arc::clone(&d.driver.trade_models),
                trade_wallet: d.driver.trade_wallet.clone(),
                chain_engine: Some(Arc::clone(&d.driver.engine)),
                durable: Arc::clone(&d.driver.durable),
                ..MusigImpl::default()
            };
            let store = musig.durable.store().expect("open");
            let written = || store.trade(&id).unwrap().expect("a row");
            {
                let model = musig.trade_model(&id).unwrap();
                let mut model = model.lock().unwrap();
                let fault = FailingDirSync::new(dir.path()).unwrap();
                model.combine_deposit_psbts(peers_psbt.clone()).unwrap();
                assert!(musig.durable.finish(&mut model, Ok(())).is_err());
                drop(fault);
            }
            let first = written();
            assert_eq!(first.state_seq, 2, "written");

            d.chain.mine_with(vec![deposit]);
            d.driver.tick(&mut 0).await;
            d.chain.disconnect(1);
            for _ in 0..5 {
                d.chain.mine_with(vec![]);
                d.driver.tick(&mut 0).await;
            }
            let status = trade_status(&musig, &id).await;
            assert_eq!(
                (&*status.status, &*status.deposit_timeout),
                ("unsettled", "")
            );
            assert_eq!(status.deposit_deadline, 0);
            assert_eq!(d.chain.submissions(), [], "no reclaim");

            musig
                .publish_deposit_tx(Request::new(PublishDepositTxRequest {
                    trade_id: id.clone(),
                    peers_deposit_psbt: Some(DepositPsbt {
                        deposit_psbt: peers_psbt.serialize(),
                    }),
                }))
                .await
                .map(drop)
                .unwrap();
            let row = written();
            assert_eq!(row.state_seq, 2);
            assert_eq!(**row.record, **first.record, "the same record");
            let live = trade_status(&musig, &id).await;
            assert_eq!((&*live.status, live.state_seq), ("live", 2));
            assert_eq!((live.deposit_deadline, &*live.deposit_timeout), (0, ""));
        }
    }

    #[tokio::test]
    async fn a_trade_that_signs_no_payout_any_more_stays_live_whatever_its_row_is() {
        use crate::protocol::trade_tests::{Trade, Trader};

        // A client decides a close by the status of these, which is certain without the row.
        async fn stays_live(trader: Box<Trader>, state: &str) {
            let dir = tempfile::tempdir().unwrap();
            let (musig, _, id) = storing_daemon(dir.path().into(), trader).await;
            for change in [MOVE_ROW, "DELETE FROM trades"] {
                in_store(&musig, change);
                let read = status(&musig, &id).await.unwrap();
                assert_eq!(read, ("live".into(), state.into(), 1), "{change}");
            }
        }
        let mut trade = Trade::set_up(true).unwrap();
        let signer = &mut trade.buyer;
        signer
            .model
            .sign_custom_payout(
                Amount::from_sat(100_000),
                FeeRate::from_sat_per_kwu(1_000),
                &mut signer.wallet,
            )
            .unwrap();
        stays_live(Box::new(trade.buyer), "CustomPayoutSigned").await;

        let mut trade = Trade::set_up(true).unwrap();
        trade.release_swap_partial_signature().unwrap();
        let seller = &mut trade.seller.model;
        seller.compute_signed_swap_tx().unwrap();
        seller.set_seller_ready_to_release().unwrap();
        let share = *seller.my_private_key_share_for_peer_output().unwrap();
        stays_live(Box::new(trade.seller), "SellerReadyToRelease").await;

        let buyer = &mut trade.buyer;
        buyer.model.set_penalty_tx_fee_rate(None).unwrap();
        buyer.model.compute_unsigned_penalty_tx().unwrap();
        buyer
            .model
            .set_peer_private_key_share_for_my_output(share)
            .unwrap();
        buyer.model.aggregate_private_keys_for_my_output().unwrap();
        buyer.model.compute_signed_penalty_tx().unwrap();
        buyer
            .model
            .close_trade(ClosureType::Cooperative, &mut buyer.wallet)
            .unwrap();
        stays_live(Box::new(trade.buyer), "TradeClosed:Cooperative").await;
    }

    #[tokio::test]
    async fn a_degraded_trade_stays_degraded_whatever_its_row_is() {
        use crate::protocol::trade_tests::Trade;

        for released in [false, true] {
            let mut trade = Trade::set_up(true).unwrap();
            if released {
                trade.release_swap_partial_signature().unwrap();
            }
            // It signs nothing anew, and the restart that found it degraded read its row.
            let dir = tempfile::tempdir().unwrap();
            let (musig, _, id) = storing_daemon(dir.path().into(), Box::new(trade.seller)).await;
            musig.durable.mark_degraded_for_test(&id);
            for change in [MOVE_ROW, "DELETE FROM trades"] {
                in_store(&musig, change);
                assert_eq!(status(&musig, &id).await.unwrap().0, "degraded", "{change}");
            }
        }
    }

    #[tokio::test]
    async fn a_trade_whose_failed_step_kept_a_key_share_stays_live() {
        // The trade in memory is then ahead of its row, which is the one committed last.
        use crate::protocol::trade_tests::Trade;

        let mut trade = Trade::set_up(true).unwrap();
        trade.release_swap_partial_signature().unwrap();
        let seller = &mut trade.seller.model;
        seller.compute_signed_swap_tx().unwrap();
        seller.set_seller_ready_to_release().unwrap();
        let share = seller.my_private_key_share_for_peer_output().unwrap();
        let close = CloseTradeRequest {
            trade_id: trade.buyer.model.trade_id().to_owned(),
            my_output_peers_prv_key_share: Some(share.serialize().to_vec()),
            ..CloseTradeRequest::default()
        };
        let committed = trade.buyer.model.encode_record();
        let dir = tempfile::tempdir().unwrap();
        let (musig, _, id) = storing_daemon(dir.path().into(), Box::new(trade.buyer)).await;
        musig.durable.store().unwrap().fail_commits().unwrap();
        let failed = musig.close_trade(Request::new(close)).await;
        assert_eq!(reason_of(&failed.unwrap_err()), Reason::StoreFailure);
        let model = musig.trade_model(&id).unwrap();
        assert_ne!(model.lock().unwrap().encode_record(), committed);
        assert_eq!(
            status(&musig, &id).await.unwrap(),
            ("live".into(), "BuyerReadyToRelease".into(), 1)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_payout_signature_that_a_failed_commit_wrote_is_unsettled_until_the_daemon_knows_it()
    {
        use crate::protocol::trade_tests::Trade;
        use crate::trade_store::FailingDirSync;

        // The retry of the call finds the row of the first, and a restart loads it.
        for (released, restart) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut trade = Trade::set_up(true).unwrap();
            if released {
                trade.release_swap_partial_signature().unwrap();
            }
            let dir = tempfile::tempdir().unwrap();
            let (mut musig, start, id) =
                storing_daemon(dir.path().into(), Box::new(trade.seller)).await;
            let request = || custom_payout_request(&id, 100_000, 1_000);
            let live = trade_status(&musig, &id).await;
            assert_eq!(live.status, "live");
            let wanted = musig.preview_custom_payout_tx(request()).await.unwrap();

            let fault = FailingDirSync::new(dir.path()).unwrap();
            let failed = musig
                .sign_custom_payout_tx(request())
                .await
                .expect_err("the commit fails");
            assert_eq!(
                refusal(&failed),
                (Reason::StoreFailure, Outcome::MaybeApplied, None),
                "{failed}"
            );
            let unsettled = TradeStatus {
                status: "unsettled".to_owned(),
                ..live
            };
            assert_eq!(trade_status(&musig, &id).await, unsettled);
            drop(fault);
            assert_eq!(
                trade_status(&musig, &id).await,
                unsettled,
                "until it is known"
            );

            if restart {
                drop(musig);
                musig = start();
                musig.trades_ready().await.unwrap();
            } else {
                // Another split, signed beside the one in the store, does not leave the daemon
                // and does not take the place of the stored one.
                let other = custom_payout_request(&id, 100_001, 1_000);
                let refused = musig.sign_custom_payout_tx(other).await.unwrap_err();
                assert_eq!(
                    refusal(&refused),
                    (Reason::StoreFailure, Outcome::MaybeApplied, None),
                    "{refused}"
                );
                assert_eq!(trade_status(&musig, &id).await, unsettled);
                musig.sign_custom_payout_tx(request()).await.unwrap();
            }
            let settled = trade_status(&musig, &id).await;
            assert_eq!(
                (&*settled.status, &*settled.state, settled.state_seq),
                ("live", "CustomPayoutSigned", 2)
            );
            let payout = settled.custom_payout.expect("signed");
            assert_eq!(payout.tx_id, wanted.into_inner().tx_id);
            let replayed = musig.sign_custom_payout_tx(request()).await.unwrap();
            assert_eq!(replayed.into_inner().tx_id, payout.tx_id);
        }
    }

    #[tokio::test]
    async fn a_late_key_share_in_a_peers_warning_state_is_stored_and_the_close_is_illegal_state() {
        // The seller's share for the buyer's payout arrives after the seller's Warning Tx
        // confirmed. The close is refused, but the share is kept and stored, so the answer to the
        // Warning Tx is the Penalty Tx, also after a restart.
        use bdk_wallet::bitcoin::hashes::Hash as _;

        use crate::protocol::PeerWarningTxResponse;
        use crate::protocol::trade_tests::Trade;

        let mut trade = Trade::set_up(true).unwrap();
        trade.release_swap_partial_signature().unwrap();
        let seller = &mut trade.seller.model;
        let sellers_warning = seller.my_warning_tx().unwrap().tx.compute_txid();
        seller.compute_signed_swap_tx().unwrap();
        seller.set_seller_ready_to_release().unwrap();
        let share = seller.my_private_key_share_for_peer_output().unwrap();
        let buyer = &mut trade.buyer.model;
        assert!(
            buyer
                .record_peers_warning(sellers_warning, BlockHash::all_zeros())
                .unwrap()
        );
        assert_eq!(buyer.state(), TradeState::SellersWarning);
        let is_penalty = |musig: &MusigImpl, id: &str| {
            let model = musig.trade_model(id).unwrap();
            let response = model
                .lock()
                .unwrap()
                .response_to_peers_warning_tx(kwu(5_000))
                .unwrap();
            matches!(response, PeerWarningTxResponse::Penalty(_))
        };
        let dir = tempfile::tempdir().unwrap();
        let (musig, start, id) = storing_daemon(dir.path().into(), Box::new(trade.buyer)).await;
        assert!(!is_penalty(&musig, &id), "the Redirect Tx before the share");

        let refused = musig
            .close_trade(Request::new(CloseTradeRequest {
                trade_id: id.clone(),
                my_output_peers_prv_key_share: Some(share.serialize().to_vec()),
                ..CloseTradeRequest::default()
            }))
            .await
            .expect_err("no close in the peer's Warning state");
        assert_eq!(reason_of(&refused), Reason::IllegalState, "{refused}");
        assert_eq!(trade_state(&musig, &id), TradeState::SellersWarning);
        assert!(is_penalty(&musig, &id));
        drop(musig);
        let restarted = start();
        restarted.trades_ready().await.unwrap();
        assert_eq!(trade_state(&restarted, &id), TradeState::SellersWarning);
        assert!(is_penalty(&restarted, &id), "the share is stored");
    }

    /// A restart while the store does not sync loads the trades for the chain driver, but serves
    /// no call, as a row it read may not be durable yet, until a retry finds the sync working.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_restart_while_the_store_does_not_sync_serves_no_call_until_it_does() {
        use crate::protocol::trade_tests::Trade;
        use crate::trade_store::FailingDirSync;

        let trade = Trade::set_up(true).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (musig, start, id) = storing_daemon(dir.path().into(), Box::new(trade.seller)).await;
        drop(musig);
        let fault = FailingDirSync::new(dir.path()).unwrap();
        let restarted = start();
        let call = || {
            restarted.get_trade_status(Request::new(GetTradeStatusRequest {
                trade_id: id.clone(),
            }))
        };
        let refused = call().await.unwrap_err();
        assert_eq!(reason_of(&refused), Reason::StoreFailure, "{refused}");
        assert!(
            restarted.trade_models.get_trade_model(&id).is_some(),
            "loaded"
        );
        let again = call().await.unwrap_err();
        assert_eq!(reason_of(&again), Reason::StoreFailure, "{again}");
        drop(fault);
        // A call retries the sync, with no chain driver here, once per interval.
        let within = call().await.unwrap_err();
        assert_eq!(reason_of(&within), Reason::StoreFailure, "{within}");
        restarted.durable.pass_store_retry_interval();
        let served = status(&restarted, &id).await.unwrap();
        assert_eq!(served, ("live".into(), "Deposit".into(), 1));
    }

    /// A release that read no tip, as the trade kept one when it looked, is refused for a retry
    /// if the trade keeps none by the time the step runs: a failed commit that wrote nothing
    /// dropped the kept tip meanwhile, and the release would record no `t_F`. The interleaving
    /// needs a concurrent retry between the read and the step, so the rule is tested on its own.
    #[test]
    fn a_release_that_read_no_tip_is_refused_once_the_trade_keeps_none() {
        use crate::protocol::trade_tests::Trade;

        let mut seller = Trade::set_up(true).unwrap().seller.model;
        let refused = release_tip_to_record(&seller, TipRead::Skipped).unwrap_err();
        assert_eq!(reason_of(&refused), Reason::DaemonNotReady, "{refused}");
        assert_eq!(
            release_tip_to_record(&seller, TipRead::Read(Some(5))).unwrap(),
            Some(5)
        );
        let no_clock = release_tip_to_record(&seller, TipRead::Read(None)).unwrap();
        assert_eq!(no_clock, None, "a tip read with no clock to read it from");
        seller.record_release_tip(7);
        assert_eq!(
            release_tip_to_record(&seller, TipRead::Skipped).unwrap(),
            None,
            "kept"
        );
        seller.forget_pending_release_tip();
        assert_eq!(
            release_tip_to_record(&seller, TipRead::Skipped).unwrap(),
            None,
            "recorded"
        );
    }

    /// A release that the seller's state refuses records no release tip, with a store and
    /// without one: the share's guard runs before the tip is recorded.
    #[tokio::test]
    async fn a_refused_release_records_no_release_tip_in_any_state() {
        use crate::protocol::trade_tests::Trade;

        for stored in [false, true] {
            for state in TradeState::VALUES {
                let mut trade = Trade::set_up(true).unwrap();
                trade.release_swap_partial_signature().unwrap();
                trade.seller.model.set_state_for_test(state);
                let dir = tempfile::tempdir().unwrap();
                let (musig, id) = if stored {
                    let (musig, _, id) =
                        storing_daemon(dir.path().into(), Box::new(trade.seller)).await;
                    (musig, id)
                } else {
                    let id = trade.seller.model.trade_id().to_owned();
                    let musig = MusigImpl::default();
                    assert!(musig.trade_models.add_trade_model(trade.seller.model));
                    (musig, id)
                };
                let chain = Arc::new(chain::mock::MockChain::new());
                chain.mine_blocks(5);
                let musig = MusigImpl {
                    chain_engine: Some(Arc::new(ChainEngine::new(
                        Arc::clone(&chain) as _,
                        Arc::clone(&chain) as _,
                        Arc::new(MemoryOutbox::default()),
                        0,
                    ))),
                    ..musig
                };
                let released = musig
                    .sign_swap_tx(Request::new(SwapTxSignatureRequest {
                        trade_id: id.clone(),
                        seller_ready_to_release: true,
                        ..SwapTxSignatureRequest::default()
                    }))
                    .await;
                let model = musig.trade_model(&id).unwrap();
                let model = model.lock().unwrap();
                let case = format!("{state}, stored {stored}");
                if released.is_ok() {
                    assert!(
                        matches!(
                            model.state(),
                            TradeState::SellerReadyToRelease
                                | TradeState::TradeClosed(ClosureType::Cooperative)
                        ),
                        "{case}"
                    );
                } else {
                    let tips = (model.released_tip(), model.pending_release_tip());
                    assert_eq!(tips, (None, None), "{case}");
                }
                if state == TradeState::BuyersWarning {
                    assert!(released.is_err(), "{case}");
                }
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_release_whose_commit_failed_keeps_its_first_tip_on_the_retry() {
        // A failed commit may have written the release with its tip, and a retry with a later
        // tip would make another record, which the store refuses over that row for good.
        use crate::protocol::trade_tests::Trade;
        use crate::trade_store::FailingDirSync;

        let mut trade = Trade::set_up(true).unwrap();
        trade.release_swap_partial_signature().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (musig, _, id) = storing_daemon(dir.path().into(), Box::new(trade.seller)).await;
        let chain = Arc::new(chain::mock::MockChain::new());
        let first_tip = chain.mine_blocks(5).height;
        let musig = MusigImpl {
            chain_engine: Some(Arc::new(ChainEngine::new(
                Arc::clone(&chain) as _,
                Arc::clone(&chain) as _,
                Arc::new(MemoryOutbox::default()),
                0,
            ))),
            ..musig
        };
        let release = || {
            Request::new(SwapTxSignatureRequest {
                trade_id: id.clone(),
                seller_ready_to_release: true,
                ..SwapTxSignatureRequest::default()
            })
        };

        let fault = FailingDirSync::new(dir.path()).unwrap();
        let failed = musig.sign_swap_tx(release()).await.unwrap_err();
        assert_eq!(reason_of(&failed), Reason::StoreFailure, "{failed}");
        drop(fault);
        chain.mine_blocks(1);
        let first = musig.sign_swap_tx(release()).await.unwrap().into_inner();
        let released_tip = musig
            .trade_model(&id)
            .unwrap()
            .lock()
            .unwrap()
            .released_tip();
        assert_eq!(released_tip, Some(first_tip));
        assert_eq!(
            status(&musig, &id).await.unwrap(),
            ("live".into(), "SellerReadyToRelease".into(), 2)
        );
        let again = musig.sign_swap_tx(release()).await.unwrap().into_inner();
        assert_eq!(again, first);
    }

    /// A release tip kept over a failed commit that wrote the release's row stays kept over a
    /// later failed commit of another change, so the retry still makes the record on disk.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_kept_release_tip_outlives_a_failed_commit_of_another_change() {
        use crate::protocol::trade_tests::Trade;
        use crate::trade_store::FailingDirSync;

        let mut trade = Trade::set_up(true).unwrap();
        trade.release_swap_partial_signature().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (musig, _, id) = storing_daemon(dir.path().into(), Box::new(trade.seller)).await;
        let chain = Arc::new(chain::mock::MockChain::new());
        let first_tip = chain.mine_blocks(5).height;
        let musig = MusigImpl {
            chain_engine: Some(Arc::new(ChainEngine::new(
                Arc::clone(&chain) as _,
                Arc::clone(&chain) as _,
                Arc::new(MemoryOutbox::default()),
                0,
            ))),
            ..musig
        };
        let release = || {
            musig.sign_swap_tx(Request::new(SwapTxSignatureRequest {
                trade_id: id.clone(),
                seller_ready_to_release: true,
                ..SwapTxSignatureRequest::default()
            }))
        };

        let fault = FailingDirSync::new(dir.path()).unwrap();
        assert_eq!(
            reason_of(&release().await.unwrap_err()),
            Reason::StoreFailure
        );
        drop(fault);
        {
            let model = musig.trade_model(&id).unwrap();
            let mut model = model.lock().unwrap();
            // Another change of the trade, as a chain fact makes it: the store refuses it over
            // the release's row.
            model.set_start_height(1);
            assert!(musig.durable.finish(&mut model, Ok(())).is_err());
            assert_eq!(model.pending_release_tip(), Some(first_tip));
        }
        chain.mine_blocks(1);
        release().await.unwrap();
        let model = musig.trade_model(&id).unwrap();
        assert_eq!(model.lock().unwrap().released_tip(), Some(first_tip));
    }

    /// A release whose commit failed keeps its tip only if the row may be on disk. One that wrote
    /// nothing, as on a full disk, where SQLite rolls the transaction back, leaves the retry a new
    /// tip; a row that cannot be read keeps it, as the commit may have written it.
    #[tokio::test]
    async fn a_release_whose_commit_wrote_nothing_reads_a_new_tip_on_the_retry() {
        use crate::protocol::trade_tests::Trade;

        let refuse = "CREATE TRIGGER refuse BEFORE UPDATE ON trades \
                      BEGIN SELECT RAISE(ABORT, 'refused'); END";
        let cases = [
            (refuse, "DROP TRIGGER refuse", false),
            (
                "ALTER TABLE trades RENAME TO away",
                "ALTER TABLE away RENAME TO trades",
                true,
            ),
        ];
        for (fault, undo, kept) in cases {
            let mut trade = Trade::set_up(true).unwrap();
            trade.release_swap_partial_signature().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let (musig, _, id) = storing_daemon(dir.path().into(), Box::new(trade.seller)).await;
            let chain = Arc::new(chain::mock::MockChain::new());
            let first_tip = chain.mine_blocks(5).height;
            let musig = MusigImpl {
                chain_engine: Some(Arc::new(ChainEngine::new(
                    Arc::clone(&chain) as _,
                    Arc::clone(&chain) as _,
                    Arc::new(MemoryOutbox::default()),
                    0,
                ))),
                ..musig
            };
            let release = || {
                musig.sign_swap_tx(Request::new(SwapTxSignatureRequest {
                    trade_id: id.clone(),
                    seller_ready_to_release: true,
                    ..SwapTxSignatureRequest::default()
                }))
            };
            let tips = || {
                let model = musig.trade_model(&id).unwrap();
                let model = model.lock().unwrap();
                (model.released_tip(), model.pending_release_tip())
            };

            in_store(&musig, fault);
            let failed = release().await.unwrap_err();
            assert_eq!(reason_of(&failed), Reason::StoreFailure, "{failed}");
            let pending = kept.then_some(first_tip);
            assert_eq!(tips(), (None, pending), "kept {kept}");
            in_store(&musig, undo);
            let retry_tip = chain.mine_blocks(1).height;
            release().await.unwrap();
            let expected = if kept { first_tip } else { retry_tip };
            assert_eq!(tips().0, Some(expected), "kept {kept}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_release_or_close_that_a_failed_commit_wrote_is_unsettled_until_the_daemon_knows_it()
    {
        use crate::protocol::trade_tests::Trade;
        use crate::trade_store::FailingDirSync;

        fn assert_failed<T: std::fmt::Debug>(call: Result<T>) {
            let expected = (Reason::StoreFailure, Outcome::MaybeApplied, None);
            assert_eq!(refusal(&call.unwrap_err()), expected);
        }
        let read = |status: &str, state: &str, seq| (status.to_owned(), state.to_owned(), seq);

        // The repeat of the call finds the row of the first, and a restart loads it.
        for restart in [false, true] {
            let trade = Trade::set_up(true).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let (mut musig, start, id) =
                storing_daemon(dir.path().into(), Box::new(trade.buyer)).await;
            let fault = FailingDirSync::new(dir.path()).unwrap();
            assert_failed(musig.get_partial_signatures(release_request(&id)).await);
            drop(fault);
            let unsettled = read("unsettled", "Deposit", 1);
            assert_eq!(status(&musig, &id).await.unwrap(), unsettled);
            let settled = read("live", "BuyerReadyToRelease", 2);
            if restart {
                drop(musig);
                musig = start();
                assert_eq!(status(&musig, &id).await.unwrap(), settled);
            }
            let released = musig.get_partial_signatures(release_request(&id)).await;
            let share = released.unwrap().into_inner();
            assert!(share.swap_tx_input_partial_signature.is_some());
            assert_eq!(status(&musig, &id).await.unwrap(), settled);

            let mut trade = Trade::set_up(true).unwrap();
            trade.release_swap_partial_signature().unwrap();
            let seller = &mut trade.seller.model;
            seller.compute_signed_swap_tx().unwrap();
            seller.set_seller_ready_to_release().unwrap();
            let share = seller.my_private_key_share_for_peer_output().unwrap();
            let close = CloseTradeRequest {
                trade_id: trade.buyer.model.trade_id().to_owned(),
                my_output_peers_prv_key_share: Some(share.serialize().to_vec()),
                ..CloseTradeRequest::default()
            };
            let close = || Request::new(close.clone());
            let dir = tempfile::tempdir().unwrap();
            let (mut musig, start, id) =
                storing_daemon(dir.path().into(), Box::new(trade.buyer)).await;
            let fault = FailingDirSync::new(dir.path()).unwrap();
            // The received share is committed first. The same commit, made anew as the failed
            // step ends, finds its row but cannot sync it, so the trade stays unsettled, and a
            // repeat of the close fails the same way before the close is tried.
            assert_failed(musig.close_trade(close()).await);
            let unsettled = read("unsettled", "BuyerReadyToRelease", 1);
            assert_eq!(status(&musig, &id).await.unwrap(), unsettled);
            assert_failed(musig.close_trade(close()).await);
            assert_eq!(status(&musig, &id).await.unwrap(), unsettled);
            drop(fault);
            if restart {
                drop(musig);
                musig = start();
                let stored = read("live", "BuyerReadyToRelease", 2);
                assert_eq!(status(&musig, &id).await.unwrap(), stored);
            }
            musig.close_trade(close()).await.unwrap();
            let settled = read("live", "TradeClosed:Cooperative", 3);
            assert_eq!(status(&musig, &id).await.unwrap(), settled);
        }
    }

    /// The received share is already on disk and synced, so only the close's own commit fails.
    /// That commit wrote its row: a restart loads the closed trade, and without a restart the
    /// repeat answers only once it wrote the row again with a sync.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_close_whose_own_commit_failed_is_unsettled_until_a_sync_or_a_restart() {
        use crate::protocol::trade_tests::Trade;
        use crate::trade_store::FailingDirSync;

        fn assert_failed<T: std::fmt::Debug>(call: Result<T>) {
            let expected = (Reason::StoreFailure, Outcome::MaybeApplied, None);
            assert_eq!(refusal(&call.unwrap_err()), expected);
        }
        let read = |status: &str, state: &str, seq| (status.to_owned(), state.to_owned(), seq);

        for restart in [false, true] {
            let mut trade = Trade::set_up(true).unwrap();
            trade.release_swap_partial_signature().unwrap();
            let seller = &mut trade.seller.model;
            seller.compute_signed_swap_tx().unwrap();
            seller.set_seller_ready_to_release().unwrap();
            let share = *seller.my_private_key_share_for_peer_output().unwrap();
            let buyer = &mut trade.buyer.model;
            buyer
                .set_peer_private_key_share_for_my_output(share)
                .unwrap();
            buyer.aggregate_private_keys_for_my_output().unwrap();
            let close = CloseTradeRequest {
                trade_id: buyer.trade_id().to_owned(),
                my_output_peers_prv_key_share: Some(share.serialize().to_vec()),
                ..CloseTradeRequest::default()
            };
            let close = || Request::new(close.clone());
            let dir = tempfile::tempdir().unwrap();
            let (mut musig, start, id) =
                storing_daemon(dir.path().into(), Box::new(trade.buyer)).await;
            let unsettled = read("unsettled", "BuyerReadyToRelease", 1);
            let fault = FailingDirSync::new(dir.path()).unwrap();
            assert_failed(musig.close_trade(close()).await);
            assert_eq!(status(&musig, &id).await.unwrap(), unsettled);
            // The repeat finds the close row but cannot sync it again.
            assert_failed(musig.close_trade(close()).await);
            assert_eq!(status(&musig, &id).await.unwrap(), unsettled);
            drop(fault);
            let settled = read("live", "TradeClosed:Cooperative", 2);
            if restart {
                drop(musig);
                musig = start();
                assert_eq!(status(&musig, &id).await.unwrap(), settled);
            }
            let closed = musig.close_trade(close()).await.unwrap().into_inner();
            assert_eq!(status(&musig, &id).await.unwrap(), settled);
            let again = musig.close_trade(close()).await.unwrap().into_inner();
            assert_eq!(again, closed);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_setup_whose_first_commit_failed_after_the_write_stays_a_setup() {
        use crate::durable_trades::tests::StoreWallet;
        use crate::protocol::trade_tests::{TestWallet, Trade};
        use crate::trade_store::FailingDirSync;

        let dir = tempfile::tempdir().unwrap();
        let wallet = Arc::new(StoreWallet::new(TestWallet::funded(9)));
        let musig = MusigImpl::with_trade_wallet(wallet as _)
            .with_trade_store(dir.path().to_path_buf(), Arc::default());
        musig.trades_ready().await.unwrap();
        let model = Trade::set_up(true).unwrap().seller.model;
        let id = model.trade_id().to_owned();
        let fault = FailingDirSync::new(dir.path()).unwrap();
        let failed = musig.durable.commit(&model).unwrap_err();
        assert_eq!(reason_of(&failed), Reason::StoreFailure);
        drop(fault);
        assert!(musig.trade_models.add_trade_model(model));
        let store = musig.durable.store().unwrap();
        assert_eq!(store.trade(&id).unwrap().map(|row| row.state_seq), Some(1));
        assert_eq!(
            status(&musig, &id).await.unwrap(),
            ("setup".into(), "Deposit".into(), 0)
        );
    }

    fn custom_payout_request(
        trade_id: &str,
        seller_amount: u64,
        fee_rate: u64,
    ) -> Request<CustomPayoutPsbtRequest> {
        Request::new(CustomPayoutPsbtRequest {
            trade_id: trade_id.to_owned(),
            sellers_payout_amount_excluding_fee: seller_amount,
            fee_rate,
        })
    }

    fn custom_close(trade_id: &str, peers_psbt: &[u8]) -> Request<CustomCloseTradeRequest> {
        Request::new(CustomCloseTradeRequest {
            trade_id: trade_id.to_owned(),
            peers_custom_payout_psbt: peers_psbt.to_vec(),
        })
    }

    fn trade_state(musig: &MusigImpl, trade_id: &str) -> TradeState {
        musig.trade_model(trade_id).unwrap().lock().unwrap().state()
    }

    async fn custom_payout_status(musig: &MusigImpl, trade_id: &str) -> Option<CustomPayoutStatus> {
        musig
            .get_trade_status(Request::new(GetTradeStatusRequest {
                trade_id: trade_id.to_owned(),
            }))
            .await
            .unwrap()
            .into_inner()
            .custom_payout
    }

    #[tokio::test]
    #[expect(clippy::too_many_lines, reason = "one row per refused peer PSBT")]
    async fn a_custom_close_takes_only_the_peers_verified_signatures_and_closes_once_sent() {
        // INV-0006-01 and -02 on the handler (ADR-0006 D5, Defect 1): each tampered peer PSBT is
        // refused with its typed error, and the trade stays in CustomPayoutSigned with nothing
        // sent. The untouched PSBT finalizes the same bytes on both sides, under the txid both
        // signatures returned. The first send has an unknown outcome on these wallets, so the
        // trade closes only at the retry that sends it. The step takes no wallet (its handler
        // has none to take), so the test wallet stands for the BMP wallet in every row.
        use Reason::{PeerPsbtInvalid, PeerSignatureInvalid};
        use bdk_wallet::bitcoin::opcodes::OP_TRUE;
        use bdk_wallet::bitcoin::{Psbt, ScriptBuf, TapSighashType, Witness};
        type Change = Box<dyn Fn(&mut Psbt)>;
        let [(buyer, _, buyer_id), (seller, seller_wallet, seller_id)] = custom_payout_daemons();
        let from_buyer = buyer
            .sign_custom_payout_tx(custom_payout_request(&buyer_id, 100_000, 1_000))
            .await
            .unwrap()
            .into_inner();
        let from_seller = seller
            .sign_custom_payout_tx(custom_payout_request(&seller_id, 100_000, 1_000))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(from_buyer.tx_id, from_seller.tx_id, "one payout");
        let peer = Psbt::deserialize(&from_buyer.psbt).unwrap();
        let sellers = Psbt::deserialize(&from_seller.psbt).unwrap();
        let (&seller_leaf, &seller_sig) = sellers.inputs[0].tap_script_sigs.iter().next().unwrap();
        let cases: [(&str, Change, Reason); 7] = [
            (
                "final witness",
                Box::new(|p| {
                    p.inputs[0].final_script_witness = Some(Witness::from_slice(&[[1u8; 64]]));
                }),
                PeerPsbtInvalid,
            ),
            (
                "final script sig",
                Box::new(|p| {
                    p.inputs[1].final_script_sig = Some(ScriptBuf::from_bytes(vec![0x51]));
                }),
                PeerPsbtInvalid,
            ),
            (
                "our own key",
                Box::new(move |p| {
                    p.inputs[0].tap_script_sigs.insert(seller_leaf, seller_sig);
                }),
                PeerPsbtInvalid,
            ),
            (
                "explicit sighash",
                Box::new(|p| {
                    for sig in p.inputs[1].tap_script_sigs.values_mut() {
                        sig.sighash_type = TapSighashType::All;
                    }
                }),
                PeerPsbtInvalid,
            ),
            (
                "signature of the other input",
                Box::new(|p| {
                    let other = *p.inputs[1].tap_script_sigs.values().next().unwrap();
                    for sig in p.inputs[0].tap_script_sigs.values_mut() {
                        *sig = other;
                    }
                }),
                PeerSignatureInvalid,
            ),
            (
                "added leaf",
                Box::new(|p| {
                    for (script, _) in p.inputs[0].tap_scripts.values_mut() {
                        script.push_opcode(OP_TRUE);
                    }
                }),
                PeerPsbtInvalid,
            ),
            (
                "other unsigned tx",
                Box::new(|p| p.unsigned_tx.output[0].value -= Amount::ONE_SAT),
                PeerPsbtInvalid,
            ),
        ];
        let mut refused_psbts: Vec<(&str, Vec<u8>, Reason)> = cases
            .iter()
            .map(|(case, change, reason)| {
                let mut psbt = peer.clone();
                change(&mut psbt);
                (*case, psbt.serialize(), *reason)
            })
            .collect();
        refused_psbts.push(("above 4096 bytes", vec![0; 4_097], PeerPsbtInvalid));
        refused_psbts.push(("not a PSBT", vec![1, 2, 3], PeerPsbtInvalid));
        for (case, bytes, reason) in refused_psbts {
            let refused = seller
                .custom_close_trade(custom_close(&seller_id, &bytes))
                .await
                .expect_err(case);
            assert_eq!(reason_of(&refused), reason, "{case}: {refused}");
            assert_eq!(
                trade_state(&seller, &seller_id),
                TradeState::CustomPayoutSigned,
                "{case}"
            );
        }
        assert_eq!(seller_wallet.published(), vec![], "nothing sent");

        let first = seller
            .custom_close_trade(custom_close(&seller_id, &from_buyer.psbt))
            .await
            .expect_err("the first send has an unknown outcome");
        assert_eq!(reason_of(&first), Reason::BroadcastFailed, "{first}");
        assert_eq!(
            trade_state(&seller, &seller_id),
            TradeState::CustomPayoutSigned,
            "not closed before the tx reached the network"
        );
        let closed = seller
            .custom_close_trade(custom_close(&seller_id, &from_buyer.psbt))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            trade_state(&seller, &seller_id),
            TradeState::TradeClosed(ClosureType::Custom)
        );
        let tx: Transaction = consensus::deserialize(&closed.custom_payout_tx).unwrap();
        assert_eq!(tx.compute_txid().to_string(), from_seller.tx_id);
        assert_eq!(seller_wallet.published(), vec![tx.clone(), tx.clone()]);
        let again = seller
            .custom_close_trade(custom_close(&seller_id, &from_buyer.psbt))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(again, closed, "a repeated call returns the same bytes");
        // A tampered PSBT gets the refusal it gets after a restart, not the stored success,
        // although the replay digest of the step leaves out its final witness.
        let mut tampered = peer.clone();
        tampered.inputs[0].final_script_witness = Some(Witness::from_slice(&[[1u8; 64]]));
        let refused = seller
            .custom_close_trade(custom_close(&seller_id, &tampered.serialize()))
            .await
            .expect_err("final witness within the run");
        assert_eq!(reason_of(&refused), PeerPsbtInvalid, "{refused}");

        buyer
            .custom_close_trade(custom_close(&buyer_id, &from_seller.psbt))
            .await
            .expect_err("the first send has an unknown outcome");
        let buyers = buyer
            .custom_close_trade(custom_close(&buyer_id, &from_seller.psbt))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(buyers, closed, "the same bytes in the other order");

        // After a restart, with no step stored: the same PSBT returns the same bytes and sends
        // them again, and a tampered one is still refused, on the closed trade.
        let (seller_again, wallet_again) = restarted(&seller, &seller_id);
        let mut tampered = peer.clone();
        tampered.inputs[0].final_script_witness = Some(Witness::from_slice(&[[1u8; 64]]));
        let refused = seller_again
            .custom_close_trade(custom_close(&seller_id, &tampered.serialize()))
            .await
            .expect_err("final witness after a restart");
        assert_eq!(reason_of(&refused), PeerPsbtInvalid, "{refused}");
        let replayed = seller_again
            .custom_close_trade(custom_close(&seller_id, &from_buyer.psbt))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(replayed, closed);
        assert_eq!(wallet_again.published(), vec![tx]);
        assert_eq!(
            trade_state(&seller_again, &seller_id),
            TradeState::TradeClosed(ClosureType::Custom)
        );
        let status = custom_payout_status(&seller, &seller_id).await;
        assert_eq!(
            status,
            Some(CustomPayoutStatus {
                tx_id: from_seller.tx_id.clone(),
                buyers_payout_amount_including_fee: from_seller.buyers_payout_amount_including_fee,
                sellers_payout_amount_including_fee: from_seller
                    .sellers_payout_amount_including_fee,
                fee_rate: 1_000,
                finalized: true,
                // Closed after the send, on a daemon without an engine.
                send_state: "SENT".to_owned(),
            })
        );
    }

    #[tokio::test]
    async fn sign_custom_payout_tx_builds_before_it_stores_and_signs_one_version_only() {
        // INV-0006-03: a request that does not build or whose rate is out of bounds fails
        // and leaves the trade as it was, so a readjusted one signs its own values, which the
        // preview showed. Once signed, the same values replay the stored PSBT, also on a restart
        // over a wallet without the trade's keys, which could not sign it again, and any other
        // values are a conflict.
        let [(buyer, _, id), _] = custom_payout_daemons();
        let request = |amount, rate| custom_payout_request(&id, amount, rate);
        // BP + SP = 260,000 sat; at 1,000 sat/kwu the fee is 1,182 sat and the seller pays 591.
        for (amount, rate, reason) in [
            (259_100, 1_000, Reason::PayoutNotBuildable),
            (259_900, 1_000, Reason::PayoutNotBuildable),
            (500, 1_000, Reason::PayoutNotBuildable),
            (100_000, 100, Reason::InvalidRequest),
            (100_000, 20_000, Reason::InvalidRequest),
        ] {
            let case = format!("{amount} sat at {rate} sat/kwu");
            let refused = buyer
                .sign_custom_payout_tx(request(amount, rate))
                .await
                .expect_err(&case);
            assert_eq!(reason_of(&refused), reason, "{case}: {refused}");
            let previewed = buyer
                .preview_custom_payout_tx(request(amount, rate))
                .await
                .expect_err(&case);
            assert_eq!(reason_of(&previewed), reason, "{case}: {previewed}");
            assert_eq!(trade_state(&buyer, &id), TradeState::Deposit, "{case}");
        }
        let over_budget = buyer
            .sign_custom_payout_tx(request(100_000, 20_000))
            .await
            .expect_err("above 5% of BP + SP");
        assert_eq!(refusal(&over_budget).2.as_deref(), Some("feeRate"));
        assert_eq!(custom_payout_status(&buyer, &id).await, None);

        let preview = buyer
            .preview_custom_payout_tx(request(120_000, 2_000))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(preview.fee, 2_364);
        assert_eq!(preview.sellers_payout_amount_including_fee, 120_000 - 1_182);
        assert_eq!(
            preview.buyers_payout_amount_including_fee,
            260_000 - (120_000 - 1_182) - 2_364
        );
        // A preview stores and signs nothing: another one, then a signature of the first values.
        assert_eq!(trade_state(&buyer, &id), TradeState::Deposit);
        assert_eq!(custom_payout_status(&buyer, &id).await, None);
        let other = buyer
            .preview_custom_payout_tx(request(130_000, 2_500))
            .await
            .unwrap()
            .into_inner();
        assert_ne!(other.tx_id, preview.tx_id);
        assert_eq!(trade_state(&buyer, &id), TradeState::Deposit);
        let signed = buyer
            .sign_custom_payout_tx(request(120_000, 2_000))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            (
                signed.tx_id.as_str(),
                signed.buyers_payout_amount_including_fee,
                signed.sellers_payout_amount_including_fee
            ),
            (
                preview.tx_id.as_str(),
                preview.buyers_payout_amount_including_fee,
                preview.sellers_payout_amount_including_fee
            )
        );
        let replayed = buyer
            .sign_custom_payout_tx(request(120_000, 2_000))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(replayed, signed);

        let (restarted, _) = restarted(&buyer, &id);
        for musig in [&buyer, &restarted] {
            let replayed = musig
                .sign_custom_payout_tx(request(120_000, 2_000))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(replayed, signed, "the stored PSBT, signed once");
            for (amount, rate) in [(120_001, 2_000), (120_000, 2_001), (100_000, 1_000)] {
                let refused = musig
                    .sign_custom_payout_tx(request(amount, rate))
                    .await
                    .expect_err("other values");
                assert_eq!(reason_of(&refused), Reason::ConflictingReplay, "{refused}");
            }
            assert_eq!(trade_state(musig, &id), TradeState::CustomPayoutSigned);
            let status = custom_payout_status(musig, &id).await.expect("signed");
            assert_eq!(
                (status.tx_id, status.fee_rate, status.finalized),
                (signed.tx_id.clone(), 2_000, false)
            );
        }
    }

    #[tokio::test]
    async fn without_an_engine_a_custom_close_publishes_the_custom_payout_tx_on_every_call() {
        let mut trade = crate::protocol::trade_tests::Trade::set_up(true).unwrap();
        for trader in [&mut trade.buyer, &mut trade.seller] {
            let (amount, rate) = (Amount::from_sat(100_000), FeeRate::from_sat_per_kwu(1_000));
            trader
                .model
                .sign_custom_payout(amount, rate, &mut trader.wallet)
                .unwrap();
        }
        let buyers_psbt = trade.buyer.model.custom_payout_psbt().unwrap().serialize();
        let (musig, wallet) = seller_without_an_engine(trade.seller);
        let close = || {
            Request::new(CustomCloseTradeRequest {
                trade_id: "SellerAsTaker".to_owned(),
                peers_custom_payout_psbt: buyers_psbt.clone(),
            })
        };
        musig
            .custom_close_trade(close())
            .await
            .expect_err("the first publish has an unknown outcome");
        let model = musig.trade_model("SellerAsTaker").unwrap();
        // ADR-0006 D5: not closed until the tx reached the network; the retry closes.
        let signed_custom_tx = {
            let model = model.lock().unwrap();
            assert!(
                !model.is_closed(),
                "not closed before the broadcast succeeded"
            );
            model.signed_custom_payout_tx().unwrap().clone()
        };
        let retried = musig
            .custom_close_trade(close())
            .await
            .unwrap()
            .into_inner();
        let custom_tx: Transaction = consensus::deserialize(&retried.custom_payout_tx).unwrap();
        assert_eq!(custom_tx, signed_custom_tx);
        assert!(model.lock().unwrap().is_closed());
        assert_eq!(wallet.published(), vec![custom_tx.clone(), custom_tx]);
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
                block: chain::observe::BlockRef {
                    height: 7,
                    hash: BlockHash::all_zeros(),
                },
            }],
            alerts: vec![],
        };
        let wire = chain_status_proto(&status).encode_to_vec();
        let contains = |needle: &[u8]| wire.windows(needle.len()).any(|w| w == needle);
        assert!(!contains(&witness_element), "no witness");
        assert!(!contains(&consensus::serialize(&spending_tx)), "no raw tx");
        assert!(contains(&txid.to_byte_array()), "the txid, as 32 bytes");
    }

    #[tokio::test]
    async fn an_overlong_trade_id_is_refused_before_a_key_is_taken() -> anyhow::Result<()> {
        use crate::durable_trades::tests::StoreWallet;
        use crate::protocol::trade_tests::TestWallet;

        let musig =
            MusigImpl::with_trade_wallet(Arc::new(StoreWallet::new(TestWallet::funded(9))) as _);
        let init = |trade_id: String| {
            Request::new(PubKeySharesRequest {
                trade_id,
                my_role: crate::pb::musigrpc::Role::SellerAsMaker.into(),
                fee_rate_negotiation: None,
            })
        };
        let refused = musig
            .init_trade(init("t".repeat(MAX_TRADE_ID_LEN + 1)))
            .await
            .expect_err("too long");
        let detail = error::detail(&refused).expect("a detail");
        assert_eq!(detail.reason(), Reason::InvalidRequest);
        assert_eq!(detail.field.as_deref(), Some("tradeId"));
        musig.init_trade(init("t".repeat(MAX_TRADE_ID_LEN))).await?;
        Ok(())
    }

    fn unix_secs_now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn push_estimate(
        sat_per_kwu: u64,
        observed_at_unix_secs: u64,
    ) -> Request<SetFeeRateEstimateRequest> {
        Request::new(SetFeeRateEstimateRequest {
            sat_per_kwu,
            observed_at_unix_secs,
        })
    }

    async fn estimate_of(musig: &MusigImpl) -> FeeEstimate {
        musig.fee_estimator.estimate(Instant::now()).await
    }

    #[tokio::test]
    async fn a_pushed_fee_estimate_within_the_bounds_is_taken_and_one_outside_refused() {
        // INV-0003-01 for SetFeeRateEstimate, and ADR-0003 D1: out of bounds is refused, not
        // clamped, and a refused push leaves the slot as it was.
        use protocol::fees::{FEE_RATE_CAP, FEE_RATE_FLOOR};

        let musig = MusigImpl::default();
        assert_eq!(estimate_of(&musig).await, FeeEstimate::Missing);
        let now = unix_secs_now();
        musig
            .set_fee_rate_estimate(push_estimate(250, now))
            .await
            .unwrap();
        assert_eq!(
            estimate_of(&musig).await,
            FeeEstimate::Fresh(FEE_RATE_FLOOR)
        );
        musig
            .set_fee_rate_estimate(push_estimate(250_000, now))
            .await
            .unwrap();
        assert_eq!(estimate_of(&musig).await, FeeEstimate::Fresh(FEE_RATE_CAP));
        for refused in [0, 249, 250_001, u64::MAX] {
            let status = musig
                .set_fee_rate_estimate(push_estimate(refused, now))
                .await
                .expect_err("out of bounds");
            let detail = error::detail(&status).expect("a detail");
            assert_eq!(detail.reason(), Reason::InvalidRequest, "{refused}");
            assert_eq!(detail.field.as_deref(), Some("satPerKwu"));
            assert_eq!(estimate_of(&musig).await, FeeEstimate::Fresh(FEE_RATE_CAP));
        }
    }

    #[tokio::test]
    async fn a_new_trade_needs_a_fresh_fee_estimate_and_a_replay_does_not() -> anyhow::Result<()> {
        // INV-0003-04 (rpc) and the fourth InitTrade precondition of ADR-0009 D3: refused
        // retryably before any key or record exists, and answered once a fresh estimate is
        // pushed; the replay of a created trade is never gated.
        use crate::durable_trades::tests::StoreWallet;
        use crate::protocol::trade_tests::TestWallet;

        let dir = tempfile::tempdir()?;
        let mut musig =
            MusigImpl::with_trade_wallet(Arc::new(StoreWallet::new(TestWallet::funded(9))) as _)
                .with_trade_store(dir.path().to_path_buf(), Arc::default());
        musig.fee_estimator = Arc::default();
        let init = || {
            Request::new(PubKeySharesRequest {
                trade_id: "t".to_owned(),
                my_role: crate::pb::musigrpc::Role::SellerAsMaker.into(),
                fee_rate_negotiation: None,
            })
        };
        let refused_while = |status: Status| {
            let detail = error::detail(&status).expect("a detail");
            assert_eq!(detail.reason(), Reason::FeeEstimateStale, "{status}");
            assert_eq!(detail.outcome(), Outcome::NotAppliedRetryable);
            assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        };
        refused_while(musig.init_trade(init()).await.expect_err("missing"));
        let max_age = fees::FEE_ESTIMATE_MAX_AGE.as_secs();
        musig
            .set_fee_rate_estimate(push_estimate(2_000, unix_secs_now() - max_age - 1))
            .await?;
        refused_while(musig.init_trade(init()).await.expect_err("stale"));
        let unknown = status(&musig, "t").await.expect_err("no trade, no record");
        assert_eq!(reason_of(&unknown), Reason::TradeNotFound);

        musig
            .set_fee_rate_estimate(push_estimate(2_000, unix_secs_now()))
            .await?;
        let created = musig.init_trade(init()).await?.into_inner();
        musig.fee_estimator = Arc::default();
        assert_eq!(musig.init_trade(init()).await?.into_inner(), created);
        Ok(())
    }

    #[tokio::test]
    async fn a_signet_daemon_without_a_node_starts_no_trade_until_the_client_pushes()
    -> anyhow::Result<()> {
        // The estimator a daemon on compact block filters gets (`with_trade_wallet`, no node):
        // off regtest it has no value of its own, so no trade starts on a made-up estimate.
        use crate::durable_trades::tests::StoreWallet;
        use crate::protocol::trade_tests::TestWallet;

        let dir = tempfile::tempdir()?;
        let mut wallet = StoreWallet::new(TestWallet::funded(9));
        wallet.network = Network::Signet;
        let musig = MusigImpl::with_trade_wallet(Arc::new(wallet) as _)
            .with_trade_store(dir.path().to_path_buf(), Arc::default());
        let init = || {
            Request::new(PubKeySharesRequest {
                trade_id: "t".to_owned(),
                my_role: crate::pb::musigrpc::Role::SellerAsMaker.into(),
                fee_rate_negotiation: None,
            })
        };
        let err = musig.init_trade(init()).await.expect_err("no estimate");
        assert_eq!(reason_of(&err), Reason::FeeEstimateStale, "{err}");
        musig
            .set_fee_rate_estimate(push_estimate(2_000, unix_secs_now()))
            .await?;
        musig.init_trade(init()).await?;
        Ok(())
    }

    #[tokio::test]
    async fn a_negotiating_init_replays_its_stored_answer_after_the_estimate_moved() {
        // ADR-0009 D3: a replay is answered from its step, never negotiated again on the new
        // estimate, and another negotiation for the same trade id creates no second trade.
        let taker = negotiating_daemon(0, 1_000).await;
        let a = taker_ranges(&taker).await;
        taker
            .set_fee_rate_estimate(push_estimate(2_000, unix_secs_now()))
            .await
            .unwrap();
        assert_eq!(taker_ranges(&taker).await, a);
        let changed = taker
            .init_trade(negotiating_init(
                crate::pb::musigrpc::Role::BuyerAsTaker,
                FeeRateNegotiation {
                    max_fee_rate: Some(1_000),
                    ..FeeRateNegotiation::default()
                },
            ))
            .await
            .expect_err("another negotiation");
        assert_eq!(reason_of(&changed), Reason::TradeAlreadyExists);

        let maker = negotiating_daemon(1, 1_000).await;
        let b = maker_answer(&maker, &a).await.unwrap();
        maker
            .set_fee_rate_estimate(push_estimate(1_500, unix_secs_now()))
            .await
            .unwrap();
        assert_eq!(maker_answer(&maker, &a).await.unwrap(), b);
    }

    /// A daemon on a funded regtest wallet of `keychain` whose client pushed `estimate`.
    async fn negotiating_daemon(keychain: u32, estimate: u64) -> MusigImpl {
        use crate::durable_trades::tests::StoreWallet;
        use crate::protocol::trade_tests::TestWallet;

        let musig = MusigImpl::with_trade_wallet(Arc::new(StoreWallet::new(TestWallet::funded(
            keychain,
        ))) as _);
        musig
            .set_fee_rate_estimate(push_estimate(estimate, unix_secs_now()))
            .await
            .unwrap();
        musig
    }

    fn bounds(min_sat_per_kwu: u64, max_sat_per_kwu: u64) -> FeeRateBounds {
        FeeRateBounds {
            min_sat_per_kwu,
            max_sat_per_kwu,
        }
    }

    fn negotiating_init(
        role: crate::pb::musigrpc::Role,
        negotiation: FeeRateNegotiation,
    ) -> Request<PubKeySharesRequest> {
        Request::new(PubKeySharesRequest {
            trade_id: "t".to_owned(),
            my_role: role.into(),
            fee_rate_negotiation: Some(negotiation),
        })
    }

    /// The taker's own ranges, from `InitTrade` with an empty negotiation.
    async fn taker_ranges(taker: &MusigImpl) -> PubKeySharesResponse {
        taker
            .init_trade(negotiating_init(
                crate::pb::musigrpc::Role::BuyerAsTaker,
                FeeRateNegotiation::default(),
            ))
            .await
            .unwrap()
            .into_inner()
    }

    /// The maker's `InitTrade` with the taker's ranges of `taker`.
    async fn maker_answer(
        maker: &MusigImpl,
        taker: &PubKeySharesResponse,
    ) -> Result<PubKeySharesResponse> {
        let negotiation = FeeRateNegotiation {
            peers_deposit_tx_fee_rate_range: taker.deposit_tx_fee_rate_range,
            peers_prepared_tx_fee_rate_range: taker.prepared_tx_fee_rate_range,
            max_fee_rate: None,
        };
        Ok(maker
            .init_trade(negotiating_init(
                crate::pb::musigrpc::Role::SellerAsMaker,
                negotiation,
            ))
            .await?
            .into_inner())
    }

    fn nonce_request(
        peer: &PubKeySharesResponse,
        deposit_tx_fee_rate: u64,
        prepared_tx_fee_rate: u64,
    ) -> Request<NonceSharesRequest> {
        Request::new(NonceSharesRequest {
            trade_id: "t".to_owned(),
            buyer_output_peers_pub_key_share: peer.buyer_output_pub_key_share.clone(),
            seller_output_peers_pub_key_share: peer.seller_output_pub_key_share.clone(),
            peers_multisig_script_key: peer.multisig_script_key.clone(),
            deposit_tx_fee_rate,
            prepared_tx_fee_rate,
            trade_amount: 200_000,
            buyers_security_deposit: 30_000,
            sellers_security_deposit: 30_000,
            trade_fee_receiver: None,
            redirect_receiver_bound: 1,
        })
    }

    fn refusal(status: &Status) -> (Reason, Outcome, Option<String>) {
        let detail = error::detail(status).unwrap_or_else(|| panic!("no detail in {status}"));
        (detail.reason(), detail.outcome(), detail.field)
    }

    #[tokio::test]
    async fn negotiated_fee_rates_go_from_the_takers_ranges_to_both_nonce_rounds() {
        // INV-0003-02 and -03 through the daemon steps: e_m = 1.3 x e_t is accepted at
        // e_m, and both GetNonceShares take exactly the rates of B.
        let taker = negotiating_daemon(0, 1_000).await;
        let maker = negotiating_daemon(1, 1_300).await;
        let a = taker_ranges(&taker).await;
        // The deposit range is around ceil(1.2 x 1,000) = 1,200.
        assert_eq!(a.deposit_tx_fee_rate_range, Some(bounds(960, 1_800)));
        assert_eq!(a.prepared_tx_fee_rate_range, Some(bounds(800, 1_500)));
        assert_eq!(
            (a.deposit_tx_fee_rate, a.prepared_tx_fee_rate),
            (None, None)
        );
        let b = maker_answer(&maker, &a).await.unwrap();
        // The maker's deposit estimate ceil(1.2 x 1,300) = 1,560 and 1,300 lie in both ranges.
        assert_eq!(
            (b.deposit_tx_fee_rate, b.prepared_tx_fee_rate),
            (Some(1_560), Some(1_300))
        );
        assert_eq!(b.deposit_tx_fee_rate_range, None);

        maker
            .get_nonce_shares(nonce_request(&a, 1_560, 1_300))
            .await
            .unwrap();
        // The taker's estimate moved in between: the rates of B still go in.
        taker
            .set_fee_rate_estimate(push_estimate(4_000, unix_secs_now()))
            .await
            .unwrap();
        taker
            .get_nonce_shares(nonce_request(&b, 1_560, 1_300))
            .await
            .unwrap();
        for musig in [&taker, &maker] {
            let model = musig.trade_model("t").unwrap();
            let agreement = *lock_trade_model(&model).unwrap().fee_agreement().unwrap();
            assert_eq!(
                agreement.rates,
                Some(AgreedFeeRates {
                    deposit: kwu(1_560),
                    prepared: kwu(1_300),
                })
            );
        }
    }

    #[tokio::test]
    async fn the_maker_accepts_at_the_edge_of_both_ranges_and_refuses_one_past_it() {
        // INV-0003-03 boundaries. The taker's ranges are [960, 1,800] and [800, 1,500]. A maker
        // estimate of 1,875 has the own ranges [1,800, 3,375] and [1,500, 2,813]: the rates are
        // the taker's maxima and the maker's minima at once. At 1,877 both own minima pass them.
        let taker = negotiating_daemon(0, 1_000).await;
        let a = taker_ranges(&taker).await;
        let maker = negotiating_daemon(1, 1_875).await;
        let b = maker_answer(&maker, &a).await.unwrap();
        assert_eq!(
            (b.deposit_tx_fee_rate, b.prepared_tx_fee_rate),
            (Some(1_800), Some(1_500))
        );

        let maker = negotiating_daemon(1, 1_877).await;
        let refused = maker_answer(&maker, &a).await.expect_err("no common rate");
        assert_eq!(
            refusal(&refused),
            (
                Reason::FeeRateMismatch,
                Outcome::NotAppliedPermanent,
                Some("feeRateNegotiation.peersDepositTxFeeRateRange".to_owned())
            )
        );
        // e_m = 2 x e_t: refused too, and nothing was created, so a closer estimate succeeds.
        let maker = negotiating_daemon(1, 2_000).await;
        let refused = maker_answer(&maker, &a).await.expect_err("too far apart");
        assert_eq!(refusal(&refused).0, Reason::FeeRateMismatch);
        let unknown = status(&maker, "t").await.expect_err("no trade");
        assert_eq!(reason_of(&unknown), Reason::TradeNotFound);
        maker
            .set_fee_rate_estimate(push_estimate(1_000, unix_secs_now()))
            .await
            .unwrap();
        let b = maker_answer(&maker, &a).await.unwrap();
        assert_eq!(
            (b.deposit_tx_fee_rate, b.prepared_tx_fee_rate),
            (Some(1_200), Some(1_000))
        );
    }

    #[tokio::test]
    async fn the_nonce_round_refuses_rates_other_than_the_agreed_ones_before_any_change() {
        // ADR-0003 D2: the taker refuses a B rate outside its ranges, the maker any rate but its
        // own answer; each refusal changes nothing, so the corrected request goes through.
        let taker = negotiating_daemon(0, 1_000).await;
        let maker = negotiating_daemon(1, 1_000).await;
        let a = taker_ranges(&taker).await;
        let b = maker_answer(&maker, &a).await.unwrap();
        let mismatch = |field: &str| {
            (
                Reason::FeeRateMismatch,
                Outcome::NotAppliedPermanent,
                Some(field.to_owned()),
            )
        };
        for (deposit, prepared, field) in [
            (1_801, 1_000, "depositTxFeeRate"),
            (959, 1_000, "depositTxFeeRate"),
            (1_200, 1_501, "preparedTxFeeRate"),
            (1_200, 799, "preparedTxFeeRate"),
        ] {
            let refused = taker
                .get_nonce_shares(nonce_request(&b, deposit, prepared))
                .await
                .expect_err("outside the taker's ranges");
            assert_eq!(refusal(&refused), mismatch(field), "{deposit} {prepared}");
        }
        // Rates at the edges of the ranges would do for the taker, but not for this maker.
        let refused = maker
            .get_nonce_shares(nonce_request(&a, 1_800, 1_000))
            .await
            .expect_err("not the maker's answer");
        assert_eq!(refusal(&refused), mismatch("depositTxFeeRate"));
        // Out of bounds is a malformed request whatever was agreed (INV-0003-01).
        let refused = maker
            .get_nonce_shares(nonce_request(&a, 1_200, 249))
            .await
            .expect_err("below the floor");
        assert_eq!(
            refusal(&refused),
            (
                Reason::InvalidRequest,
                Outcome::NotAppliedPermanent,
                Some("preparedTxFeeRate".to_owned())
            )
        );
        maker
            .get_nonce_shares(nonce_request(&a, 1_200, 1_000))
            .await
            .unwrap();
        taker
            .get_nonce_shares(nonce_request(&b, 1_200, 1_000))
            .await
            .unwrap();
    }

    /// `musig` with a chain engine on a mock chain, as a daemon whose trades size a Redirect
    /// reserve.
    fn with_mock_engine(mut musig: MusigImpl) -> MusigImpl {
        let chain = Arc::new(chain::mock::MockChain::new());
        musig.chain_engine = Some(Arc::new(ChainEngine::new(
            Arc::clone(&chain) as _,
            chain,
            Arc::new(MemoryOutbox::default()),
            0,
        )));
        musig
    }

    #[tokio::test]
    async fn the_redirect_receiver_bound_is_refused_out_of_range_before_any_change() {
        // ADR-0003 D4 (e): every trade sizes a reserve, so 0 (the unset field) and a bound past
        // the TRUC limit are malformed requests; the corrected one then goes through.
        let taker = negotiating_daemon(0, 1_000).await;
        let maker = with_mock_engine(negotiating_daemon(1, 1_000).await);
        let a = taker_ranges(&taker).await;
        maker_answer(&maker, &a).await.unwrap();
        for bound in [0, fees::MAX_REDIRECT_RECEIVERS + 1] {
            let refused = maker
                .get_nonce_shares(Request::new(NonceSharesRequest {
                    redirect_receiver_bound: bound,
                    ..nonce_request(&a, 1_200, 1_000).into_inner()
                }))
                .await
                .expect_err("out of range");
            assert_eq!(
                refusal(&refused),
                (
                    Reason::InvalidRequest,
                    Outcome::NotAppliedPermanent,
                    Some("redirectReceiverBound".to_owned())
                ),
                "{bound}"
            );
        }
        let model = maker.trade_model("t").unwrap();
        assert_eq!(
            lock_trade_model(&model)
                .unwrap()
                .redirect_reserve_amount()
                .unwrap(),
            None
        );
        maker
            .get_nonce_shares(Request::new(NonceSharesRequest {
                redirect_receiver_bound: 20,
                ..nonce_request(&a, 1_200, 1_000).into_inner()
            }))
            .await
            .unwrap();
        // 4 x 1,000 sat/kwu is below the floor of 12,500, for 444 + 20 x 172 + 674 wu.
        assert_eq!(
            lock_trade_model(&model)
                .unwrap()
                .redirect_reserve_amount()
                .unwrap(),
            Some(Amount::from_sat(56_975))
        );
    }

    #[tokio::test]
    async fn a_daemon_without_a_chain_engine_pays_and_holds_no_redirect_reserve() {
        // ADR-0003 D4 (e): only the chain driver spends and releases a reserve, so a daemon that
        // runs none sizes none and its half deposit has one output less. The bound is checked
        // all the same, as the client's contract does not depend on the daemon's engine.
        let taker = negotiating_daemon(0, 1_000).await;
        let a = taker_ranges(&taker).await;
        let mut outputs = vec![];
        for maker in [
            negotiating_daemon(1, 1_000).await,
            with_mock_engine(negotiating_daemon(1, 1_000).await),
        ] {
            maker_answer(&maker, &a).await.unwrap();
            let refused = maker
                .get_nonce_shares(Request::new(NonceSharesRequest {
                    redirect_receiver_bound: 0,
                    ..nonce_request(&a, 1_200, 1_000).into_inner()
                }))
                .await
                .expect_err("the unset bound");
            assert_eq!(refusal(&refused).0, Reason::InvalidRequest);
            let sent = maker
                .get_nonce_shares(Request::new(NonceSharesRequest {
                    redirect_receiver_bound: 20,
                    ..nonce_request(&a, 1_200, 1_000).into_inner()
                }))
                .await
                .unwrap()
                .into_inner();
            let half = Psbt::deserialize(&sent.half_deposit_psbt).unwrap();
            let model = maker.trade_model("t").unwrap();
            let reserve = lock_trade_model(&model)
                .unwrap()
                .redirect_reserve_amount()
                .unwrap();
            outputs.push((reserve, half.unsigned_tx.output.len()));
        }
        let [(none, without), (some, with)] = outputs[..] else {
            panic!("two makers: {outputs:?}");
        };
        assert_eq!(none, None, "no reserve without an engine");
        assert_eq!(some, Some(Amount::from_sat(56_975)));
        assert_eq!(without + 1, with, "the reserve output only with an engine");
    }

    #[tokio::test]
    async fn a_get_nonce_shares_the_wallet_cannot_fund_is_insufficient_funds_naming_the_reserve() {
        // ADR-0003 D4 (e) through the daemon step: 300,000 sat fund either half of the trade, but
        // not with the reserve for the largest bound, R = 506,325 sat. The refusal names R, may be
        // retried once funded, and leaves no nonce behind.
        use crate::durable_trades::tests::StoreWallet;
        use crate::protocol::trade_tests::TestWallet;
        let taker = negotiating_daemon(0, 1_000).await;
        let maker = with_mock_engine(MusigImpl::with_trade_wallet(Arc::new(StoreWallet::new(
            TestWallet::with_funds(1, Amount::from_sat(300_000)),
        )) as _));
        maker
            .set_fee_rate_estimate(push_estimate(1_000, unix_secs_now()))
            .await
            .unwrap();
        let a = taker_ranges(&taker).await;
        maker_answer(&maker, &a).await.unwrap();
        let bound = fees::MAX_REDIRECT_RECEIVERS;
        let refused = maker
            .get_nonce_shares(Request::new(NonceSharesRequest {
                redirect_receiver_bound: bound,
                ..nonce_request(&a, 1_200, 1_000).into_inner()
            }))
            .await
            .expect_err("no funds for the reserve");
        let (reason, outcome, _) = refusal(&refused);
        assert_eq!(reason, Reason::InsufficientFunds, "{refused}");
        assert_eq!(outcome, Outcome::NotAppliedRetryable, "{refused}");
        let reserve = fees::reserve_amount(FeeRate::from_sat_per_kwu(1_000), bound).unwrap();
        assert_eq!(reserve, Amount::from_sat(506_325));
        assert!(
            refused.message().contains(&reserve.to_string()),
            "{refused}"
        );
        // R and the shortfall, structured. The coins fund the half without the reserve,
        // so what is missing is part of R.
        let shortfall = error::detail(&refused)
            .and_then(|d| d.reserve_shortfall)
            .expect("a structured shortfall");
        assert_eq!(shortfall.reserve, reserve.to_sat());
        assert!(
            (1..=reserve.to_sat()).contains(&shortfall.missing),
            "{shortfall:?}"
        );
        let model = maker.trade_model("t").unwrap();
        let model = lock_trade_model(&model).unwrap();
        assert!(model.my_nonce_shares().is_err(), "no nonce was made");
    }

    #[tokio::test]
    async fn a_malformed_or_misplaced_fee_rate_negotiation_is_refused_before_any_key() {
        use crate::pb::musigrpc::Role as R;
        let maker = negotiating_daemon(1, 1_000).await;
        let refused = |status: Status| refusal(&status);
        let negotiation = |deposit, prepared, max_fee_rate| FeeRateNegotiation {
            peers_deposit_tx_fee_rate_range: deposit,
            peers_prepared_tx_fee_rate_range: prepared,
            max_fee_rate,
        };
        let cases = [
            (
                R::SellerAsMaker,
                negotiation(Some(bounds(1_000, 900)), Some(bounds(800, 1_500)), None),
                Reason::InvalidPeerData,
                "feeRateNegotiation.peersDepositTxFeeRateRange",
            ),
            (
                R::SellerAsMaker,
                negotiation(Some(bounds(960, 1_800)), Some(bounds(249, 1_500)), None),
                Reason::InvalidPeerData,
                "feeRateNegotiation.peersPreparedTxFeeRateRange",
            ),
            (
                R::SellerAsMaker,
                negotiation(Some(bounds(960, 250_001)), Some(bounds(800, 1_500)), None),
                Reason::InvalidPeerData,
                "feeRateNegotiation.peersDepositTxFeeRateRange",
            ),
            (
                R::SellerAsMaker,
                negotiation(Some(bounds(960, 1_800)), None, None),
                Reason::InvalidRequest,
                "feeRateNegotiation.peersPreparedTxFeeRateRange",
            ),
            (
                R::BuyerAsTaker,
                negotiation(Some(bounds(960, 1_800)), None, None),
                Reason::InvalidRequest,
                "feeRateNegotiation.peersDepositTxFeeRateRange",
            ),
            (
                R::BuyerAsTaker,
                negotiation(None, None, Some(0)),
                Reason::InvalidRequest,
                "feeRateNegotiation.maxFeeRate",
            ),
        ];
        for (role, negotiation, reason, field) in cases {
            let status = maker
                .init_trade(negotiating_init(role, negotiation))
                .await
                .expect_err("refused");
            assert_eq!(
                refused(status),
                (reason, Outcome::NotAppliedPermanent, Some(field.to_owned())),
                "{role:?} {field}"
            );
        }
        let unknown = status(&maker, "t").await.expect_err("no trade");
        assert_eq!(reason_of(&unknown), Reason::TradeNotFound);
    }

    #[test]
    fn a_trade_without_fee_rate_negotiation_is_refused_on_mainnet_only() {
        // INV-0003-02, -03: mainnet refuses trades today (`trades_allowed_on`); once it opens,
        // the path without negotiation stays closed there.
        let estimate = FeeRate::from_sat_per_kwu(1_000);
        for network in [Network::Regtest, Network::Signet] {
            assert!(
                negotiate_fee_rates(Role::SellerAsMaker, None, estimate, network)
                    .unwrap()
                    .is_none()
            );
        }
        let err = negotiate_fee_rates(Role::SellerAsMaker, None, estimate, Network::Bitcoin)
            .expect_err("refused");
        assert_eq!(
            refusal(&err),
            (
                Reason::InvalidRequest,
                Outcome::NotAppliedPermanent,
                Some("feeRateNegotiation".to_owned())
            )
        );
        let negotiated = negotiate_fee_rates(
            Role::BuyerAsTaker,
            Some(&FeeRateNegotiation::default()),
            estimate,
            Network::Bitcoin,
        );
        assert!(negotiated.unwrap().is_some());
    }

    #[tokio::test]
    async fn a_user_maximum_lowers_the_top_of_the_own_ranges() {
        // ADR-0003 D1: a maximum below the estimate leaves a range of that one rate.
        let taker = negotiating_daemon(0, 1_000).await;
        let a = taker
            .init_trade(negotiating_init(
                crate::pb::musigrpc::Role::SellerAsTaker,
                FeeRateNegotiation {
                    max_fee_rate: Some(1_000),
                    ..FeeRateNegotiation::default()
                },
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(a.deposit_tx_fee_rate_range, Some(bounds(960, 1_000)));
        assert_eq!(a.prepared_tx_fee_rate_range, Some(bounds(800, 1_000)));
        let taker = negotiating_daemon(0, 1_000).await;
        let a = taker
            .init_trade(negotiating_init(
                crate::pb::musigrpc::Role::SellerAsTaker,
                FeeRateNegotiation {
                    max_fee_rate: Some(500),
                    ..FeeRateNegotiation::default()
                },
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(a.prepared_tx_fee_rate_range, Some(bounds(500, 500)));
    }

    #[tokio::test]
    async fn a_trade_without_negotiation_takes_any_rate_within_the_bounds() {
        // The path of clients that do not negotiate yet: nothing in the response, no check
        // beyond the bounds, and the regtest estimate (the floor) plays no part.
        let taker = negotiating_daemon(0, 1_000).await;
        let maker = negotiating_daemon(1, 1_000).await;
        let init = |role: crate::pb::musigrpc::Role| {
            Request::new(PubKeySharesRequest {
                trade_id: "t".to_owned(),
                my_role: role.into(),
                fee_rate_negotiation: None,
            })
        };
        let a = taker
            .init_trade(init(crate::pb::musigrpc::Role::BuyerAsTaker))
            .await
            .unwrap()
            .into_inner();
        let b = maker
            .init_trade(init(crate::pb::musigrpc::Role::SellerAsMaker))
            .await
            .unwrap()
            .into_inner();
        for response in [&a, &b] {
            assert_eq!(response.deposit_tx_fee_rate_range, None);
            assert_eq!(response.prepared_tx_fee_rate_range, None);
            assert_eq!(response.deposit_tx_fee_rate, None);
            assert_eq!(response.prepared_tx_fee_rate, None);
        }
        maker
            .get_nonce_shares(nonce_request(&a, 3_000, 2_500))
            .await
            .unwrap();
        taker
            .get_nonce_shares(nonce_request(&b, 3_000, 2_500))
            .await
            .unwrap();
        let model = taker.trade_model("t").unwrap();
        assert!(lock_trade_model(&model).unwrap().fee_agreement().is_none());
    }

    fn bump(tx_kind: TxKind, target_fee_rate: u64) -> Request<BumpFeeRequest> {
        Request::new(BumpFeeRequest {
            trade_id: "SellerAsTaker".to_owned(),
            tx_kind: tx_kind.into(),
            target_fee_rate,
        })
    }

    fn queued(outbox: &MemoryOutbox) -> Vec<Submission> {
        outbox.entries().into_iter().map(|e| e.submission).collect()
    }

    #[tokio::test]
    async fn a_bump_replaces_the_queued_child_and_a_retry_or_a_lower_target_changes_nothing() {
        // The package of a Warning Tx posted under a relay floor of 10,000 is
        // dropped from the mempool, and rebuilt at 20,000 from the coin locked for its first
        // child, which the new one replaces in the queue. The mock takes no replacement in its
        // mempool; the fees that a node asks of one are the wallet's tests.
        let (musig, chain, outbox) = seller_to_post_a_warning(Some(kwu(10_000)), SPARE).await;
        let posted = musig
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        let warning: Transaction = consensus::deserialize(&posted.warning_tx).unwrap();
        let first: Transaction =
            consensus::deserialize(posted.cpfp_child_tx.as_deref().expect("a child")).unwrap();
        assert!(chain.evict(first.compute_txid()) && chain.evict(warning.compute_txid()));
        let bumped = musig
            .bump_fee(bump(TxKind::Warning, 20_000))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(bumped.parent_tx, posted.warning_tx);
        let child: Transaction =
            consensus::deserialize(bumped.cpfp_child_tx.as_deref().expect("a child")).unwrap();
        assert_ne!(child, first);
        assert_eq!(
            child.input[0].previous_output,
            first.input[0].previous_output
        );
        assert_eq!(
            child.input[1].previous_output,
            first.input[1].previous_output
        );
        assert!(package_reaches(
            &musig,
            &warning,
            &child,
            SPARE,
            kwu(20_000)
        ));
        let package = Submission::Package {
            parent: warning,
            child,
        };
        assert_eq!(queued(&outbox), vec![package.clone()]);
        assert!(chain.submissions().contains(&package));
        let wallet = Arc::clone(musig.trade_wallet().unwrap());
        assert!(
            wallet
                .lock()
                .await
                .unwrap()
                .is_utxo_locked(first.input[1].previous_output)
        );

        // The same request: its stored answer. A target the package pays: the package as queued.
        for target in [20_000, 15_000, 10_000] {
            let again = musig
                .bump_fee(bump(TxKind::Warning, target))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(again, bumped, "{target}");
            assert_eq!(queued(&outbox), vec![package.clone()]);
        }
    }

    #[tokio::test]
    async fn a_bump_whose_child_the_node_refuses_while_it_holds_the_parent_fails() {
        // ADR-0005 D6: the Warning Tx pays the relay floor of 2,000, so the package the node
        // refuses goes out as the parent alone, which the node holds already with the first
        // child. The new child is not in: the bump is not taken, and stays queued.
        let (mut musig, chain, outbox) = seller_to_post_a_warning(Some(kwu(2_000)), SPARE).await;
        musig.fee_estimator = estimator(Some(kwu(5_000)));
        let posted = musig
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        let first: Transaction =
            consensus::deserialize(posted.cpfp_child_tx.as_deref().expect("a child")).unwrap();
        // The mock keeps the first child and takes no replacement.
        let err = musig
            .bump_fee(bump(TxKind::Warning, 10_000))
            .await
            .expect_err("the child is not in");
        let detail = error::detail(&err).expect("a detail");
        assert_eq!(
            (detail.reason(), detail.outcome()),
            (Reason::BroadcastFailed, Outcome::MaybeApplied),
            "{err}"
        );
        let queue = queued(&outbox);
        let [Submission::Package { child, .. }] = &queue[..] else {
            panic!("one package queued");
        };
        assert_ne!(child, &first);
        assert_eq!(detail.txid, Some(child.compute_txid().to_string()));
        // Once the node lets the first child go, a retry sends the queued one.
        assert!(chain.evict(first.compute_txid()));
        let again = musig
            .bump_fee(bump(TxKind::Warning, 10_000))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(again.cpfp_child_tx, Some(consensus::serialize(child)));
        assert!(chain.in_mempool(child.compute_txid()));
    }

    #[tokio::test]
    async fn a_bump_refused_by_a_node_without_package_relay_names_its_child() {
        // ADR-0005 D6 without packages: the parent goes first and the node holds it with the
        // first child, then refuses the new child as a conflict. The failure names that child,
        // as on a node with package relay.
        let (mut musig, chain, outbox) = seller_to_post_a_warning(Some(kwu(2_000)), SPARE).await;
        musig.fee_estimator = estimator(Some(kwu(5_000)));
        chain.set_refuse_packages(true);
        let posted = musig
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        let first: Transaction =
            consensus::deserialize(posted.cpfp_child_tx.as_deref().expect("a child")).unwrap();
        assert!(chain.in_mempool(first.compute_txid()));
        let err = musig
            .bump_fee(bump(TxKind::Warning, 10_000))
            .await
            .expect_err("the child is not in");
        let detail = error::detail(&err).expect("a detail");
        assert_eq!(detail.reason(), Reason::BroadcastFailed, "{err}");
        let queue = queued(&outbox);
        let [Submission::Package { child, .. }] = &queue[..] else {
            panic!("one package queued");
        };
        assert_ne!(child, &first);
        assert_eq!(detail.txid, Some(child.compute_txid().to_string()));
    }

    #[tokio::test]
    async fn a_bump_whose_child_was_dropped_as_invalid_never_answers_success() {
        // The node calls the package and then the parent alone invalid, so the engine keeps the
        // parent queued alone. A retry finds the parent in the mempool; it must not answer the
        // bump as done, with no child going out.
        let (mut musig, chain, outbox) = seller_to_post_a_warning(Some(kwu(2_000)), SPARE).await;
        musig.fee_estimator = estimator(Some(kwu(5_000)));
        let posted = musig
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        let warning: Transaction = consensus::deserialize(&posted.warning_tx).unwrap();
        chain.script_outcome(Some(chain::observe::BroadcastOutcome::Invalid(
            "bad child".to_owned(),
        )));
        let dropped = |err: &Status| {
            let detail = error::detail(err).expect("a detail");
            assert_eq!(detail.reason(), Reason::IllegalState, "{err}");
            detail.txid.clone().expect("the child's txid")
        };
        let first = musig
            .bump_fee(bump(TxKind::Warning, 10_000))
            .await
            .expect_err("dropped");
        let child_txid = dropped(&first);
        assert_eq!(queued(&outbox), vec![Submission::Single(warning.clone())]);
        assert_ne!(child_txid, warning.compute_txid().to_string());
        chain.script_outcome(None);
        assert!(chain.in_mempool(warning.compute_txid()));
        let retry = musig
            .bump_fee(bump(TxKind::Warning, 10_000))
            .await
            .expect_err("still dropped");
        assert_eq!(dropped(&retry), child_txid);
    }

    #[tokio::test]
    async fn a_bump_replayed_after_its_tx_left_the_queue_answers_only_for_a_block() {
        // The engine lets a tx go once it is final in a block, and drops it once a competing
        // spend is: only the first leaves the stored answer true. The chain driver queues its next
        // tx meanwhile, our Claim Tx or its answer to the peer's Warning Tx.
        for competing in [false, true] {
            let outbox = Arc::new(MemoryOutbox::default());
            let mut posting = Posting::new(
                Some(kwu(10_000)),
                SPARE,
                WARNING_VALID,
                Arc::clone(&outbox) as _,
            )
            .await;
            let musig = posting.daemon();
            let posted = musig
                .publish_warning_tx(publish_warning())
                .await
                .unwrap()
                .into_inner();
            let warning: Transaction = consensus::deserialize(&posted.warning_tx).unwrap();
            let first: Transaction =
                consensus::deserialize(posted.cpfp_child_tx.as_deref().expect("a child")).unwrap();
            assert!(
                posting.chain.evict(first.compute_txid())
                    && posting.chain.evict(warning.compute_txid())
            );
            let bumped = musig
                .bump_fee(bump(TxKind::Warning, 20_000))
                .await
                .unwrap()
                .into_inner();
            let child: Transaction =
                consensus::deserialize(bumped.cpfp_child_tx.as_deref().expect("a child")).unwrap();
            for tx in [&warning, &child] {
                assert!(posting.chain.evict(tx.compute_txid()));
            }
            if competing {
                posting.chain.mine_with(vec![posting.peer_warning.clone()]);
            } else {
                posting.chain.mine_with(vec![warning.clone(), child]);
            }
            posting
                .chain
                .mine_blocks(protocol::chain_watch::FINAL_DEPTH);
            posting.driver.sync_once().await.unwrap();
            let warning_txid = warning.compute_txid();
            assert!(
                outbox.entries().iter().all(|e| e.txid() != warning_txid),
                "competing: {competing}"
            );
            let replayed = musig.bump_fee(bump(TxKind::Warning, 20_000)).await;
            if competing {
                let err = replayed.expect_err("not in a block");
                assert_eq!(reason_of(&err), Reason::IllegalState, "{err}");
            } else {
                assert_eq!(replayed.unwrap().into_inner(), bumped);
            }
            // A new target once the driver moved the trade on, by the peer's Warning Tx or by our
            // claim: the chain tells why nothing is bumped.
            if !competing {
                let claim = outbox.entries()[0].submission.main_tx().clone();
                posting.chain.mine_with(vec![claim]);
                posting
                    .chain
                    .mine_blocks(protocol::chain_watch::FINAL_DEPTH);
                posting.driver.sync_once().await.unwrap();
                assert_ne!(
                    state_of(&musig),
                    TradeState::SellersWarning,
                    "closed by the claim"
                );
            }
            let err = musig
                .bump_fee(bump(TxKind::Warning, 25_000))
                .await
                .expect_err("nothing to bump");
            let expected = if competing {
                Reason::InputsSpent
            } else {
                Reason::TxAlreadyConfirmed
            };
            assert_eq!(reason_of(&err), expected, "{err}");
        }
    }

    #[tokio::test]
    async fn a_bump_the_backend_does_not_take_stays_queued_and_a_retry_sends_it() {
        let (musig, chain, outbox) = seller_to_post_a_warning(Some(kwu(10_000)), SPARE).await;
        let posted = musig
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        let warning: Transaction = consensus::deserialize(&posted.warning_tx).unwrap();
        let first: Transaction =
            consensus::deserialize(posted.cpfp_child_tx.as_deref().expect("a child")).unwrap();
        assert!(chain.evict(first.compute_txid()) && chain.evict(warning.compute_txid()));
        chain.script_outcome(Some(chain::observe::BroadcastOutcome::Unknown(
            "timeout".to_owned(),
        )));
        let err = musig
            .bump_fee(bump(TxKind::Warning, 20_000))
            .await
            .expect_err("not taken");
        let (reason, outcome, _) = refusal(&err);
        assert_eq!(
            (reason, outcome),
            (Reason::BroadcastFailed, Outcome::MaybeApplied)
        );
        let queue = queued(&outbox);
        let [Submission::Package { child, .. }] = &queue[..] else {
            panic!("one package queued");
        };
        assert_ne!(child, &first);
        chain.script_outcome(None);
        let again = musig
            .bump_fee(bump(TxKind::Warning, 20_000))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(again.cpfp_child_tx, Some(consensus::serialize(child)));
        assert!(chain.in_mempool(warning.compute_txid()));
        assert!(chain.in_mempool(child.compute_txid()));
    }

    #[tokio::test]
    async fn two_bumps_in_a_row_each_replace_the_queue_and_an_earlier_retry_agrees_with_it() {
        // The second replacement pays what a replacement of the first one must, from the
        // same coin, and a replay of the first target is answered with what is queued and sent.
        let (musig, chain, outbox) = seller_to_post_a_warning(Some(kwu(10_000)), SPARE).await;
        let posted = musig
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        let warning: Transaction = consensus::deserialize(&posted.warning_tx).unwrap();
        let first: Transaction =
            consensus::deserialize(posted.cpfp_child_tx.as_deref().expect("a child")).unwrap();
        // The mock takes no replacement, so each child leaves its mempool before the next.
        assert!(chain.evict(first.compute_txid()) && chain.evict(warning.compute_txid()));
        let second = musig
            .bump_fee(bump(TxKind::Warning, 20_000))
            .await
            .unwrap()
            .into_inner();
        let second: Transaction =
            consensus::deserialize(second.cpfp_child_tx.as_deref().expect("a child")).unwrap();
        assert!(chain.evict(second.compute_txid()) && chain.evict(warning.compute_txid()));
        let third_response = musig
            .bump_fee(bump(TxKind::Warning, 30_000))
            .await
            .unwrap()
            .into_inner();
        let third: Transaction =
            consensus::deserialize(third_response.cpfp_child_tx.as_deref().expect("a child"))
                .unwrap();
        assert_eq!(
            third.input[1].previous_output,
            first.input[1].previous_output
        );
        assert!(
            third.output[0].value < second.output[0].value,
            "a higher fee"
        );
        assert!(package_reaches(
            &musig,
            &warning,
            &third,
            SPARE,
            kwu(30_000)
        ));
        // The queue keeps what the package pays, which a tx that replaces it has to outbid.
        let warning_fee = musig
            .trade_model("SellerAsTaker")
            .unwrap()
            .lock()
            .unwrap()
            .my_warning_tx()
            .unwrap()
            .fee;
        let child_fee =
            warning.output[1].value + SPARE - third.output.iter().map(|o| o.value).sum::<Amount>();
        assert_eq!(
            outbox.entries()[0].package_fee,
            Some(warning_fee + child_fee)
        );
        let package = Submission::Package {
            parent: warning,
            child: third,
        };
        assert_eq!(queued(&outbox), vec![package.clone()]);

        let replayed = musig
            .bump_fee(bump(TxKind::Warning, 20_000))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(replayed, third_response);
        assert_eq!(queued(&outbox), vec![package.clone()]);
        assert_eq!(chain.submissions().last(), Some(&package));
    }

    #[tokio::test]
    async fn a_bump_rerun_without_its_step_answers_and_locks_from_the_queue() {
        // A restart loses the steps, and a coin lock that failed after the queue stores none:
        // the same request then runs again, finds its child queued, and locks that child's coin.
        let (mut musig, chain, outbox) = seller_to_post_a_warning(Some(kwu(10_000)), SPARE).await;
        let posted = musig
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        let warning: Transaction = consensus::deserialize(&posted.warning_tx).unwrap();
        let first: Transaction =
            consensus::deserialize(posted.cpfp_child_tx.as_deref().expect("a child")).unwrap();
        assert!(chain.evict(first.compute_txid()) && chain.evict(warning.compute_txid()));
        let bumped = musig
            .bump_fee(bump(TxKind::Warning, 20_000))
            .await
            .unwrap()
            .into_inner();
        let child: Transaction =
            consensus::deserialize(bumped.cpfp_child_tx.as_deref().expect("a child")).unwrap();
        let coin = child.input[1].previous_output;
        let queue = queued(&outbox);
        let wallet = Arc::clone(musig.trade_wallet().unwrap());
        wallet.lock().await.unwrap().unlock_utxo(coin).unwrap();
        musig.steps = Arc::default();
        let again = musig
            .bump_fee(bump(TxKind::Warning, 20_000))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(again, bumped);
        assert_eq!(queued(&outbox), queue);
        assert!(wallet.lock().await.unwrap().is_utxo_locked(coin));
    }

    #[tokio::test]
    async fn a_bump_the_wallet_cannot_fund_changes_nothing() {
        // No spare coin: the Warning Tx, which pays the relay floor of 2,000, went out alone, and
        // a child has nothing to spend besides the anchor.
        let (musig, _chain, outbox) =
            seller_to_post_a_warning(Some(kwu(2_000)), Amount::ZERO).await;
        let posted = musig
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        assert_eq!(posted.cpfp_child_tx, None);
        let wallet = Arc::clone(musig.trade_wallet().unwrap());
        let locked = || async {
            let mut locked = wallet.lock().await.unwrap().list_locked_utxos();
            locked.sort();
            locked
        };
        let (queued_before, locked_before) = (queued(&outbox), locked().await);
        let err = musig
            .bump_fee(bump(TxKind::Warning, 20_000))
            .await
            .expect_err("unfunded");
        let (reason, outcome, _) = refusal(&err);
        assert_eq!(
            (reason, outcome),
            (Reason::InsufficientFunds, Outcome::NotAppliedRetryable)
        );
        assert_eq!(queued(&outbox), queued_before);
        assert_eq!(locked().await, locked_before);
    }

    #[tokio::test]
    async fn a_warning_queued_alone_gets_its_first_child_from_a_bump() {
        // At an estimate of the cap rate the child would pass the spend cap, so the Warning Tx,
        // which pays the relay floor of 2,000, went out alone.
        let (mut musig, _chain, outbox) =
            seller_to_post_a_warning(Some(kwu(2_000)), Amount::ONE_BTC).await;
        musig.fee_estimator = estimator(Some(fees::FEE_RATE_CAP));
        let posted = musig
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        assert_eq!(posted.cpfp_child_tx, None);
        let warning: Transaction = consensus::deserialize(&posted.warning_tx).unwrap();
        // A target it pays alone: no child.
        let alone = musig
            .bump_fee(bump(TxKind::Warning, 2_000))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(alone.cpfp_child_tx, None);
        assert_eq!(queued(&outbox), vec![Submission::Single(warning.clone())]);

        let bumped = musig
            .bump_fee(bump(TxKind::Warning, 10_000))
            .await
            .unwrap()
            .into_inner();
        let child: Transaction =
            consensus::deserialize(bumped.cpfp_child_tx.as_deref().expect("a child")).unwrap();
        assert!(package_reaches(
            &musig,
            &warning,
            &child,
            Amount::ONE_BTC,
            kwu(10_000)
        ));
        assert_eq!(
            queued(&outbox),
            vec![Submission::Package {
                parent: warning,
                child
            }]
        );
    }

    #[tokio::test]
    async fn a_bump_is_refused_before_any_change_for_a_bad_request_a_tx_not_posted_or_the_cap() {
        let (musig, _chain, outbox) = seller_to_post_a_warning(Some(kwu(10_000)), SPARE).await;
        let refused = |kind, target| {
            let musig = &musig;
            async move {
                refusal(
                    &musig
                        .bump_fee(bump(kind, target))
                        .await
                        .expect_err("refused"),
                )
            }
        };
        let invalid = |field: &str| {
            (
                Reason::InvalidRequest,
                Outcome::NotAppliedPermanent,
                Some(field.to_owned()),
            )
        };
        assert_eq!(
            refused(TxKind::Warning, 20_000).await.0,
            Reason::IllegalState,
            "not posted"
        );
        musig.publish_warning_tx(publish_warning()).await.unwrap();
        let before = queued(&outbox);
        assert_eq!(
            refused(TxKind::Unspecified, 20_000).await,
            invalid("txKind")
        );
        assert_eq!(
            refused(TxKind::Warning, 249).await,
            invalid("targetFeeRate")
        );
        assert_eq!(
            refused(TxKind::Warning, 250_001).await,
            invalid("targetFeeRate")
        );
        assert_eq!(
            refused(TxKind::Redirect, 20_000).await.0,
            Reason::IllegalState
        );
        // Below the relay floor of 10,000 no node takes the package: a new request is needed.
        assert_eq!(
            refused(TxKind::Warning, 9_999).await,
            (
                Reason::FeeTooLow,
                Outcome::NotAppliedPermanent,
                Some("targetFeeRate".to_owned())
            )
        );
        // ADR-0009 D3: at the cap rate the package passes the spend cap. The cap and the
        // target are fixed by the trade and the request, so the same request fails again. The cap
        // is a quarter of what the Warning Tx spends; the wallet's tests pin the comparison.
        let err = musig
            .bump_fee(bump(TxKind::Warning, 250_000))
            .await
            .expect_err("past the cap");
        assert_eq!(refusal(&err), invalid("targetFeeRate"));
        let spent = lock_trade_model(&musig.trade_model("SellerAsTaker").unwrap())
            .unwrap()
            .my_warning_tx()
            .unwrap()
            .spent;
        let cap = fees::bump_spend_cap(spent).to_sat();
        assert!(
            err.message().contains(&format!("spend cap of {cap} sat")),
            "{err}"
        );
        assert_eq!(queued(&outbox), before);
    }

    #[tokio::test]
    async fn a_bump_without_an_engine_names_both_and_a_degraded_trade_bumps_nothing() {
        let err = MusigImpl::default()
            .bump_fee(bump(TxKind::Warning, 20_000))
            .await
            .expect_err("no chain engine");
        assert_eq!(refusal(&err).0, Reason::IllegalState);
        assert!(
            err.message().contains("--chain-watch") && err.message().contains("--wallet-peer"),
            "{err}"
        );
        // ADR-0004 D3: a degraded trade makes no new signature, a child's included.
        let (musig, _chain, outbox) = seller_to_post_a_warning(Some(kwu(10_000)), SPARE).await;
        musig.publish_warning_tx(publish_warning()).await.unwrap();
        let before = queued(&outbox);
        musig.durable.mark_degraded_for_test("SellerAsTaker");
        let err = musig
            .bump_fee(bump(TxKind::Warning, 20_000))
            .await
            .expect_err("degraded");
        assert_eq!(refusal(&err).0, Reason::TradeDegraded);
        assert_eq!(queued(&outbox), before);
    }

    #[tokio::test]
    async fn a_bump_without_a_relay_floor_is_decided_by_the_broadcast() {
        // Unlike PublishWarningTx, which needs a floor to decide whether the Warning Tx may go
        // alone, BumpFee always sends a child: a backend without a floor tells by its answer.
        let (musig, chain, outbox) = seller_to_post_a_warning(Some(kwu(10_000)), SPARE).await;
        let posted = musig
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        let warning: Transaction = consensus::deserialize(&posted.warning_tx).unwrap();
        let first: Transaction =
            consensus::deserialize(posted.cpfp_child_tx.as_deref().expect("a child")).unwrap();
        assert!(chain.evict(first.compute_txid()) && chain.evict(warning.compute_txid()));
        chain.set_relay_floor(None);
        let bumped = musig
            .bump_fee(bump(TxKind::Warning, 20_000))
            .await
            .unwrap()
            .into_inner();
        let child: Transaction =
            consensus::deserialize(bumped.cpfp_child_tx.as_deref().expect("a child")).unwrap();
        assert_eq!(
            queued(&outbox),
            vec![Submission::Package {
                parent: warning,
                child: child.clone()
            }]
        );
        assert!(chain.in_mempool(child.compute_txid()));
    }

    #[tokio::test]
    async fn equal_bumps_in_flight_make_one_child() {
        // ADR-0009 D4: the second of two equal requests waits for the trade and replays the
        // first one's step, so one child is built, queued and locked.
        let (musig, chain, outbox) = seller_to_post_a_warning(Some(kwu(10_000)), SPARE).await;
        let posted = musig
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        let warning: Transaction = consensus::deserialize(&posted.warning_tx).unwrap();
        let first: Transaction =
            consensus::deserialize(posted.cpfp_child_tx.as_deref().expect("a child")).unwrap();
        assert!(chain.evict(first.compute_txid()) && chain.evict(warning.compute_txid()));
        let (one, other) = tokio::join!(
            musig.bump_fee(bump(TxKind::Warning, 20_000)),
            musig.bump_fee(bump(TxKind::Warning, 20_000))
        );
        let (one, other) = (one.unwrap().into_inner(), other.unwrap().into_inner());
        assert_eq!(one, other);
        let child: Transaction =
            consensus::deserialize(one.cpfp_child_tx.as_deref().expect("a child")).unwrap();
        assert_eq!(
            queued(&outbox),
            vec![Submission::Package {
                parent: warning,
                child: child.clone()
            }]
        );
        let built: Vec<_> = chain
            .submissions()
            .into_iter()
            .filter_map(|submission| match submission {
                Submission::Package { child, .. } if child != first => Some(child),
                _ => None,
            })
            .collect();
        assert!(
            !built.is_empty() && built.iter().all(|c| *c == child),
            "{built:?}"
        );
    }

    #[tokio::test]
    async fn a_bump_is_refused_before_any_change_once_the_peers_warning_spent_its_inputs() {
        // Our package stays queued until the competing spend is final, and a child built for it
        // now could never confirm: it would only lock wallet coins.
        let outbox = Arc::new(MemoryOutbox::default());
        let mut posting = Posting::new(
            Some(kwu(10_000)),
            SPARE,
            WARNING_VALID,
            Arc::clone(&outbox) as _,
        )
        .await;
        let musig = posting.daemon();
        musig.publish_warning_tx(publish_warning()).await.unwrap();
        posting.chain.mine_with(vec![posting.peer_warning.clone()]);
        posting.driver.sync_once().await.unwrap();
        let wallet = Arc::clone(musig.trade_wallet().unwrap());
        let locked = || async {
            let mut locked = wallet.lock().await.unwrap().list_locked_utxos();
            locked.sort();
            locked
        };
        let (queued_before, locked_before) = (queued(&outbox), locked().await);
        let err = musig
            .bump_fee(bump(TxKind::Warning, 20_000))
            .await
            .expect_err("refused");
        assert_eq!(reason_of(&err), Reason::InputsSpent, "{err}");
        assert_eq!(queued(&outbox), queued_before);
        assert_eq!(locked().await, locked_before);
    }

    #[tokio::test]
    async fn a_bump_of_a_warning_in_a_block_is_refused() {
        let outbox = Arc::new(MemoryOutbox::default());
        let mut posting = Posting::new(
            Some(kwu(10_000)),
            SPARE,
            WARNING_VALID,
            Arc::clone(&outbox) as _,
        )
        .await;
        let musig = posting.daemon();
        let posted = musig
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        let warning: Transaction = consensus::deserialize(&posted.warning_tx).unwrap();
        posting.chain.mine_with(vec![warning]);
        posting.driver.sync_once().await.unwrap();
        let err = musig
            .bump_fee(bump(TxKind::Warning, 20_000))
            .await
            .expect_err("in a block");
        assert_eq!(reason_of(&err), Reason::TxAlreadyConfirmed, "{err}");
    }

    #[tokio::test]
    async fn a_pushed_fee_estimate_ages_from_when_it_was_observed() {
        let musig = MusigImpl::default();
        let rate = FeeRate::from_sat_per_kwu(2_000);
        let max_age = fees::FEE_ESTIMATE_MAX_AGE.as_secs();
        let now = unix_secs_now();
        musig
            .set_fee_rate_estimate(push_estimate(2_000, now - max_age - 60))
            .await
            .unwrap();
        assert_eq!(estimate_of(&musig).await, FeeEstimate::Stale(rate));
        musig
            .set_fee_rate_estimate(push_estimate(2_000, 0))
            .await
            .unwrap();
        assert_eq!(estimate_of(&musig).await, FeeEstimate::Stale(rate));
        // A clock ahead of the daemon's: fresh, for no longer than from now.
        musig
            .set_fee_rate_estimate(push_estimate(2_000, u64::MAX))
            .await
            .unwrap();
        assert_eq!(estimate_of(&musig).await, FeeEstimate::Fresh(rate));
        let later = Instant::now() + fees::FEE_ESTIMATE_MAX_AGE + Duration::from_secs(1);
        assert_eq!(
            musig.fee_estimator.estimate(later).await,
            FeeEstimate::Stale(rate)
        );
        musig
            .set_fee_rate_estimate(push_estimate(2_000, now - 60))
            .await
            .unwrap();
        assert_eq!(estimate_of(&musig).await, FeeEstimate::Fresh(rate));
    }

    /// The reason of `status`, which must carry the error model's detail.
    fn reason_of(status: &Status) -> Reason {
        error::detail(status)
            .unwrap_or_else(|| panic!("no detail in {status}"))
            .reason()
    }

    async fn status(musig: &MusigImpl, trade_id: &str) -> Result<(String, String, u64)> {
        let request = Request::new(GetTradeStatusRequest {
            trade_id: trade_id.to_owned(),
        });
        let status = musig.get_trade_status(request).await?.into_inner();
        Ok((status.status, status.state, status.state_seq))
    }

    #[tokio::test]
    async fn a_trade_status_survives_a_restart_and_a_setup_does_not() -> anyhow::Result<()> {
        use crate::durable_trades::tests::StoreWallet;
        use crate::protocol::trade_tests::{TestWallet, Trade};

        let dir = tempfile::tempdir()?;
        let daemon = |wallet: &Arc<StoreWallet>| {
            MusigImpl::with_trade_wallet(Arc::clone(wallet) as _)
                .with_trade_store(dir.path().to_path_buf(), Arc::default())
        };
        let init = |trade_id: &str| {
            Request::new(PubKeySharesRequest {
                trade_id: trade_id.to_owned(),
                my_role: crate::pb::musigrpc::Role::SellerAsMaker.into(),
                fee_rate_negotiation: None,
            })
        };
        let wallet = Arc::new(StoreWallet::new(TestWallet::funded(9)));
        wallet
            .open
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let musig = daemon(&wallet);
        // INV-0004-19: locked until the wallet is open.
        let locked = musig
            .init_trade(init("setup"))
            .await
            .expect_err("the store is locked");
        assert_eq!(reason_of(&locked), Reason::StoreLocked);
        wallet.open.store(true, std::sync::atomic::Ordering::SeqCst);

        let first = musig.init_trade(init("setup")).await?.into_inner();
        // ADR-0009 D4: the identical request is answered from its stored step, another one is
        // refused.
        let replayed = musig.init_trade(init("setup")).await?.into_inner();
        assert_eq!(replayed, first);
        let other_role = musig
            .init_trade(Request::new(PubKeySharesRequest {
                trade_id: "setup".to_owned(),
                my_role: crate::pb::musigrpc::Role::BuyerAsTaker.into(),
                fee_rate_negotiation: None,
            }))
            .await
            .expect_err("another role");
        assert_eq!(reason_of(&other_role), Reason::TradeAlreadyExists);
        assert_eq!(
            status(&musig, "setup").await?,
            ("setup".into(), "Init".into(), 0)
        );
        let unknown = status(&musig, "unknown").await.expect_err("unknown");
        assert_eq!(reason_of(&unknown), Reason::TradeNotFound);

        let trade = Trade::set_up(true)?;
        let live = trade.seller.model.trade_id().to_owned();
        musig.durable.commit(&trade.seller.model)?;
        musig.trade_models.add_trade_model(trade.seller.model);
        assert_eq!(
            status(&musig, &live).await?,
            ("live".into(), "Deposit".into(), 1)
        );
        drop(musig);

        let musig = daemon(&wallet);
        assert_eq!(
            status(&musig, &live).await?,
            ("live".into(), "Deposit".into(), 1)
        );
        assert_eq!(
            status(&musig, "setup").await?,
            ("aborted".into(), String::new(), 0)
        );
        let request = Request::new(PartialSignaturesRequest {
            trade_id: "setup".to_owned(),
            ..PartialSignaturesRequest::default()
        });
        let refused = musig
            .get_partial_signatures(request)
            .await
            .expect_err("aborted");
        assert_eq!(reason_of(&refused), Reason::SetupAborted);
        let again = musig
            .init_trade(init("setup"))
            .await
            .expect_err("an aborted id is not reused");
        assert_eq!(reason_of(&again), Reason::SetupAborted);
        Ok(())
    }

    #[tokio::test]
    async fn a_trade_whose_stored_tx_does_not_load_is_reported_degraded() -> anyhow::Result<()> {
        use crate::durable_trades::tests::StoreWallet;
        use crate::protocol::trade_tests::{TestWallet, Trade};

        let dir = tempfile::tempdir()?;
        let trade = Trade::set_up(true)?;
        let seller_id = trade.seller.model.trade_id().to_owned();
        let wallet = Arc::new(StoreWallet::new(TestWallet::funded(9)));
        let daemon = || {
            MusigImpl::with_trade_wallet(Arc::clone(&wallet) as _)
                .with_trade_store(dir.path().to_path_buf(), Arc::default())
        };
        let musig = daemon();
        musig.trades_ready().await?;
        musig.durable.commit(&trade.seller.model)?;
        musig
            .durable
            .store()
            .expect("open")
            .execute_for_test(&format!(
                "INSERT INTO outbox (txid, trade_id, entry) VALUES (x'{}', '{seller_id}', x'ff')",
                "09".repeat(32)
            ))?;
        drop(musig);

        let musig = daemon();
        assert_eq!(
            status(&musig, &seller_id).await?,
            ("degraded".into(), "Deposit".into(), 1)
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    #[expect(clippy::too_many_lines, reason = "one call per refused RPC")]
    async fn a_degraded_trade_refuses_every_step_that_signs_or_releases_a_secret() {
        // ADR-0004 D3, INV-0004-16: no step of a degraded trade signs, releases a key share or
        // decides to post the Warning Tx; the chain driver alone sends its stored txs.
        let outbox = Arc::new(MemoryOutbox::default());
        let mut posting = Posting::new(None, SPARE, WARNING_VALID, Arc::clone(&outbox) as _).await;
        let trade_id = posting.trade_id.clone();
        let musig = posting.daemon();
        musig.durable.mark_degraded_for_test(&trade_id);
        let id = || trade_id.clone();
        let refusals = [
            (
                "GetNonceShares",
                musig
                    .get_nonce_shares(Request::new(NonceSharesRequest {
                        trade_id: id(),
                        ..NonceSharesRequest::default()
                    }))
                    .await
                    .err(),
            ),
            (
                "GetPartialSignatures",
                musig
                    .get_partial_signatures(Request::new(PartialSignaturesRequest {
                        trade_id: id(),
                        ..PartialSignaturesRequest::default()
                    }))
                    .await
                    .err(),
            ),
            (
                "SignDepositTx",
                musig
                    .sign_deposit_tx(Request::new(DepositTxSignatureRequest {
                        trade_id: id(),
                        ..DepositTxSignatureRequest::default()
                    }))
                    .await
                    .err(),
            ),
            (
                "PublishDepositTx",
                musig
                    .publish_deposit_tx(Request::new(PublishDepositTxRequest {
                        trade_id: id(),
                        ..PublishDepositTxRequest::default()
                    }))
                    .await
                    .err(),
            ),
            (
                "SignSwapTx",
                musig
                    .sign_swap_tx(Request::new(SwapTxSignatureRequest {
                        trade_id: id(),
                        ..SwapTxSignatureRequest::default()
                    }))
                    .await
                    .err(),
            ),
            (
                "CloseTrade with a key share",
                musig
                    .close_trade(Request::new(CloseTradeRequest {
                        trade_id: id(),
                        my_output_peers_prv_key_share: Some(vec![1; 32]),
                        ..CloseTradeRequest::default()
                    }))
                    .await
                    .err(),
            ),
            (
                "SignCustomPayoutTx",
                musig
                    .sign_custom_payout_tx(Request::new(CustomPayoutPsbtRequest {
                        trade_id: id(),
                        ..CustomPayoutPsbtRequest::default()
                    }))
                    .await
                    .err(),
            ),
            (
                "CustomCloseTrade",
                musig
                    .custom_close_trade(Request::new(CustomCloseTradeRequest {
                        trade_id: id(),
                        ..CustomCloseTradeRequest::default()
                    }))
                    .await
                    .err(),
            ),
            (
                "PublishWarningTx",
                musig
                    .publish_warning_tx(Request::new(PublishWarningTxRequest { trade_id: id() }))
                    .await
                    .err(),
            ),
        ];
        for (call, refused) in refusals {
            let refused = refused.unwrap_or_else(|| panic!("{call} answered"));
            assert_eq!(
                reason_of(&refused),
                Reason::TradeDegraded,
                "{call}: {refused}"
            );
        }
        let model = musig.trade_model(&trade_id).unwrap();
        assert!(!model.lock().unwrap().posted_my_warning_tx());
        assert!(outbox.entries().is_empty(), "nothing queued");
    }

    #[tokio::test]
    async fn a_step_that_fails_after_the_deposit_went_out_says_so() -> anyhow::Result<()> {
        // The deposit is broadcast, then the commit of the combined PSBTs fails: the client
        // gets the store failure, told that the deposit is out, and the trade is as committed.
        use crate::durable_trades::tests::StoreWallet;
        use crate::protocol::trade_tests::{TestWallet, Trade};

        let dir = tempfile::tempdir()?;
        let mut trade = Trade::set_up(true)?;
        let seller_id = trade.seller.model.trade_id().to_owned();
        let peers_psbt = trade.buyer.model.deposit_psbt()?.serialize();
        let deposit = trade
            .buyer
            .model
            .signed_deposit_tx_with(trade.seller.model.deposit_psbt()?.clone())?;
        let wallet = Arc::new(StoreWallet::new(std::mem::replace(
            &mut trade.seller.wallet,
            TestWallet::funded(9),
        )));
        let musig = MusigImpl::with_trade_wallet(wallet as _)
            .with_trade_store(dir.path().to_path_buf(), Arc::default());
        musig.trades_ready().await?;
        musig.durable.commit(&trade.seller.model)?;
        let committed = trade.seller.model.encode_record();
        musig.trade_models.add_trade_model(trade.seller.model);
        musig.durable.store().expect("open").fail_commits()?;

        let request = Request::new(PublishDepositTxRequest {
            trade_id: seller_id.clone(),
            peers_deposit_psbt: Some(DepositPsbt {
                deposit_psbt: peers_psbt,
            }),
        });
        let failed = musig
            .publish_deposit_tx(request)
            .await
            .err()
            .expect("the commit fails");
        // MAYBE_APPLIED with the deposit's txid, through the error model (ADR-0009 D3).
        assert_eq!(failed.code(), tonic::Code::Internal);
        let detail = error::detail(&failed).expect("a detail");
        assert_eq!(detail.reason(), Reason::StoreFailure);
        assert_eq!(detail.outcome(), Outcome::MaybeApplied);
        assert_eq!(
            detail.txid.as_deref(),
            Some(deposit.compute_txid().to_string().as_str())
        );
        assert!(
            failed.message().contains("the deposit was broadcast"),
            "{}",
            failed.message()
        );
        let model = musig.trade_model(&seller_id)?;
        assert_eq!(model.lock().unwrap().encode_record(), committed);
        Ok(())
    }

    #[tokio::test]
    async fn a_close_whose_commit_failed_closes_later_from_the_stored_share() -> anyhow::Result<()>
    {
        // ADR-0004 D3, INV-0004-22: the seller's share (message F) reaches the buyer, whose close
        // commit fails. The share is on disk already, so a close without it, in the same run or
        // after a restart, closes the trade: the seller does not send it again.
        use crate::durable_trades::tests::StoreWallet;
        use crate::protocol::trade_tests::{TestWallet, Trade};

        let dir = tempfile::tempdir()?;
        let mut trade = Trade::set_up(true)?;
        trade.release_swap_partial_signature()?;
        let seller = &mut trade.seller.model;
        seller.compute_signed_swap_tx()?;
        seller.set_seller_ready_to_release()?;
        let share = seller.my_private_key_share_for_peer_output()?.serialize();
        let buyer_id = trade.buyer.model.trade_id().to_owned();
        let wallet = Arc::new(StoreWallet::new(std::mem::replace(
            &mut trade.buyer.wallet,
            TestWallet::funded(9),
        )));
        let daemon = || {
            MusigImpl::with_trade_wallet(Arc::clone(&wallet) as _)
                .with_trade_store(dir.path().to_path_buf(), Arc::default())
        };
        let close = |share: Option<Vec<u8>>| {
            Request::new(CloseTradeRequest {
                trade_id: buyer_id.clone(),
                my_output_peers_prv_key_share: share,
                ..CloseTradeRequest::default()
            })
        };
        let musig = daemon();
        musig.trades_ready().await?;
        musig.durable.commit(&trade.buyer.model)?;
        musig.trade_models.add_trade_model(trade.buyer.model);

        let store = musig.durable.store().expect("open");
        store.fail_commits_to("TradeClosed")?;
        let failed = musig.close_trade(close(Some(share.to_vec()))).await;
        assert_eq!(failed.err().map(|s| s.code()), Some(tonic::Code::Internal));
        assert_eq!(
            status(&musig, &buyer_id).await?,
            ("live".into(), "BuyerReadyToRelease".into(), 2),
            "the share is committed, the close is not"
        );
        drop((store, musig));

        let musig = daemon();
        musig.trades_ready().await?;
        let store = musig.durable.store().expect("open");
        store.fail_commits_to("TradeClosed")?;
        let failed = musig.close_trade(close(None)).await;
        assert_eq!(failed.err().map(|s| s.code()), Some(tonic::Code::Internal));
        store.heal_commits()?;
        let closed = musig.close_trade(close(None)).await?.into_inner();
        assert!(
            closed.peer_output_prv_key_share.is_some(),
            "our share goes out"
        );
        assert_eq!(
            status(&musig, &buyer_id).await?,
            ("live".into(), "TradeClosed:Cooperative".into(), 3)
        );
        Ok(())
    }

    /// ADR-0004 D3 with ADR-0009 D4: a step whose commit failed is not stored for replay, so its
    /// identical retry runs again and commits; the step stored then is the committed one, and a
    /// further retry is answered from it without a new commit.
    async fn a_step_is_replayed_only_once_its_commit_went_through() -> anyhow::Result<()> {
        use crate::durable_trades::tests::StoreWallet;
        use crate::protocol::trade_tests::{TestWallet, Trade};

        let dir = tempfile::tempdir()?;
        let mut trade = Trade::set_up(true)?;
        trade.release_swap_partial_signature()?;
        let seller = &mut trade.seller.model;
        seller.compute_signed_swap_tx()?;
        seller.set_seller_ready_to_release()?;
        let share = seller.my_private_key_share_for_peer_output()?.serialize();
        let buyer_id = trade.buyer.model.trade_id().to_owned();
        let wallet = Arc::new(StoreWallet::new(std::mem::replace(
            &mut trade.buyer.wallet,
            TestWallet::funded(9),
        )));
        let musig = MusigImpl::with_trade_wallet(wallet as _)
            .with_trade_store(dir.path().to_path_buf(), Arc::default());
        let close = || {
            Request::new(CloseTradeRequest {
                trade_id: buyer_id.clone(),
                my_output_peers_prv_key_share: Some(share.to_vec()),
                ..CloseTradeRequest::default()
            })
        };
        musig.trades_ready().await?;
        musig.durable.commit(&trade.buyer.model)?;
        musig.trade_models.add_trade_model(trade.buyer.model);

        let store = musig.durable.store().expect("open");
        store.fail_commits_to("TradeClosed")?;
        let failed = musig
            .close_trade(close())
            .await
            .expect_err("the commit fails");
        assert_eq!(reason_of(&failed), Reason::StoreFailure);
        store.heal_commits()?;
        let closed = musig.close_trade(close()).await?.into_inner();
        assert!(closed.peer_output_prv_key_share.is_some(), "the close ran");
        assert_eq!(
            status(&musig, &buyer_id).await?,
            ("live".into(), "TradeClosed:Cooperative".into(), 3)
        );
        store.fail_commits()?;
        let replayed = musig.close_trade(close()).await?.into_inner();
        assert_eq!(replayed, closed, "answered from the stored step");
        assert_eq!(
            status(&musig, &buyer_id).await?.2,
            3,
            "a replay commits nothing"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_step_is_replayed_only_once_its_commit_went_through_on_one_thread()
    -> anyhow::Result<()> {
        Box::pin(a_step_is_replayed_only_once_its_commit_went_through()).await
    }

    /// As above on the runtime musigd runs, where the store's `blocking` runs inside the step's
    /// `spawn_blocking`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_step_is_replayed_only_once_its_commit_went_through_on_the_daemons_runtime()
    -> anyhow::Result<()> {
        Box::pin(a_step_is_replayed_only_once_its_commit_went_through()).await
    }
}
