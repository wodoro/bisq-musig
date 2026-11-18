use std::fmt::{Display, Formatter};
use std::future::{self, Future};
use std::marker::{Send, Sync};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bdk_wallet::bitcoin::hashes::Hash as _;
use bdk_wallet::bitcoin::{Amount, FeeRate, Network, Psbt, Transaction, Txid, consensus};
use bdk_wallet::chain::ChainPosition;
use bdk_wallet::serde_json;
use chain::observe::Submission;
use drop_stream::DropStreamExt as _;
use futures_util::stream::{self, BoxStream, Stream, StreamExt as _, TryStream, TryStreamExt as _};
use prost::Message;
use protocol::chain_watch::{Party, SpendClass, WatchedOutput};
use protocol::fees::{self, BumpInput};
use protocol::state::{ClosureType, TradeErrorState, TradeState};
use protocol::timelocks::TimelockParams;
use serde::Serialize;
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tonic::{Request, Response, Result, Status};
use tracing::{Span, debug, error, instrument, trace, warn};
use wallet::cpfp::{CpfpError, CpfpFunding, CpfpRequest};
use wallet::error::WalletErrorKind;
use wallet::protocol_wallet_api::ProtocolWalletApi;

use crate::bmp_wallet_service::{BroadcastRejected, status_from};
use crate::chain_driver::ChainDriver;
use crate::chain_engine::{ChainEngine, OutboxEntry, TradeChainStatus};
use crate::durable_trades::DurableTrades;
use crate::error::{self, DaemonError, Outcome, Reason};
use crate::fee_estimate::FeeEstimator;
use crate::pb::convert::{CheckInSignedRange as _, SentNonceShares, TryProtoInto};
pub use crate::pb::musigrpc::musig_server::MusigServer;
use crate::pb::musigrpc::{
    CloseTradeRequest, CloseTradeResponse, CustomCloseTradeRequest, CustomCloseTradeResponse,
    CustomPayoutPsbt, CustomPayoutPsbtRequest, DepositPsbt, DepositTxSignatureRequest,
    GetTradeStatusRequest, NonceSharesMessage, NonceSharesRequest, PartialSignaturesMessage,
    PartialSignaturesRequest, PubKeySharesRequest, PubKeySharesResponse, PublishDepositTxRequest,
    PublishWarningTxRequest, PublishWarningTxResponse, SubscribeTradeChainStatusRequest,
    SubscribeTxConfirmationStatusRequest, SwapTxSignatureRequest, SwapTxSignatureResponse,
    TradeChainStatus as TradeChainStatusProto, TradeOutputSpend, TradeStatus, TxConfirmationStatus,
    musig_server,
};
pub use crate::pb::walletrpc::wallet_server::WalletServer;
use crate::pb::walletrpc::{
    ConfEvent, ConfRequest, ListUnspentRequest, ListUnspentResponse, NewAddressRequest,
    NewAddressResponse, WalletBalanceRequest, WalletBalanceResponse, wallet_server,
};
use crate::protocol::{
    ExchangedKeys, ProtocolErrorKind, TradeModel, TradeModelMemoryStore, TradeModelStore as _,
};
use crate::replay::{Replay, StepRequest, StepStore};
use crate::trade_store::StoreOutbox;
use crate::trade_wallet::TradeWallet;
use crate::wallet::{TxConfidence, WalletService};

/// The `Musig` trade-protocol service. Its trades are funded from, signed by and paid out to
/// the trade wallet; without one (see [`Self::with_trade_wallet`]), or with one on a network
/// where [`trades_allowed_on`] is false, every trade fails with `FAILED_PRECONDITION`.
///
/// Every step runs on the blocking pool (RD-31): it does wallet and signing work that must not
/// stall the async workers, and it runs to its end once started, also when its client cancels
/// or times out, so that a retry finds the step completed and replays it (ADR-0009 D4).
#[derive(Default)]
pub struct MusigImpl {
    trade_models: Arc<TradeModelMemoryStore>,
    trade_wallet: Option<Arc<dyn TradeWallet>>,
    steps: Arc<StepStore>,
    chain_engine: Option<Arc<ChainEngine>>,
    durable: Arc<DurableTrades>,
    /// The market rate for a bump target; without it the target is the floors.
    fee_estimator: Option<Arc<FeeEstimator>>,
}

impl MusigImpl {
    pub fn with_trade_wallet(trade_wallet: Arc<dyn TradeWallet>) -> Self {
        Self {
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
        };
        let task = tokio::spawn(driver.run(interval));
        self.chain_engine = Some(engine);
        (self, task)
    }

    /// Takes the fee estimate of bump targets from `estimator` (ADR-0003 D1).
    #[must_use]
    pub fn with_fee_estimator(mut self, estimator: Arc<FeeEstimator>) -> Self {
        self.fee_estimator = Some(estimator);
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

    /// The tip to track a trade from at `SignDepositTx`: `None` without an engine or if the trade
    /// is tracked already, `CHAIN_BACKEND_UNAVAILABLE` if the chain backend gives no tip.
    async fn tracking_tip(&self, trade_id: &str) -> Result<Option<u32>> {
        let Some(engine) = &self.chain_engine else {
            return Ok(None);
        };
        if engine.is_tracking(trade_id) {
            return Ok(None);
        }
        let tip = engine.tip_height().await.map_err(|e| {
            // The backend's text can name the node's URL (RW-22).
            error!(error = %e, "The chain backend gave no tip.");
            error::status(
                Reason::ChainBackendUnavailable,
                "the chain backend gives no tip",
            )
        })?;
        Ok(Some(tip))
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
    /// an unknown outcome must call again, or nothing sends it (RW-24).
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
        };
        if engine.is_queued(entry.txid()) {
            return Ok(());
        }
        engine
            .enqueue(&entry)
            .map_err(|e| outbox_failure(trade_id, &e))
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

    /// Opens the trade store and reloads its trades, once the trade wallet is open. Not on the
    /// blocking pool nor under the wallet lock, as the open waits for the wallet.
    async fn trades_ready(&self) -> Result<()> {
        match &self.trade_wallet {
            Some(trade_wallet) => self.durable.open(&self.trade_models, &**trade_wallet).await,
            None => Ok(()),
        }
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
                steps.run(&trade_id, request.step(), || {
                    let outcome = handler(request, &mut trade_model);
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
    /// is waited for, as it needs none and a sync may hold the wallet for long.
    async fn handle_musig_wallet_request<Req, Res, F>(
        &self,
        request: Request<Req>,
        handler: F,
    ) -> Result<Response<Res>>
    where
        Req: MusigRequest + StepRequest + Send + 'static,
        Res: Serialize + Message + Default + Send + 'static,
        F: FnOnce(Req, &mut TradeModel, &mut dyn ProtocolWalletApi) -> Result<Res> + Send + 'static,
    {
        handle_request_async(request, |request| async move {
            let trade_wallet = Arc::clone(self.trade_wallet()?);
            self.trades_ready().await?;
            // Looked up first, so that a request for an unknown trade fails without waiting
            // for the wallet, which a sync may hold for long.
            let trade_model = self.trade_model(request.trade_id())?;
            let (steps, durable) = (Arc::clone(&self.steps), Arc::clone(&self.durable));
            run_blocking(move || {
                let trade_id = request.trade_id().to_owned();
                refuse_if_quarantined(&trade_model)?;
                if let Some(response) = steps.replayed(&trade_id, request.step())? {
                    return Ok(response);
                }
                let mut wallet = Handle::current()
                    .block_on(trade_wallet.lock())
                    .map_err(|e| status_from(&e))?;
                let mut trade_model = lock_trade_model(&trade_model)?;
                steps.run(&trade_id, request.step(), || {
                    let outcome = handler(request, &mut trade_model, &mut *wallet);
                    durable.finish(&mut trade_model, outcome)
                })
            })
            .await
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

fn trade_not_found(trade_id: &str) -> Status {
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

/// Locks a trade model. One whose lock was poisoned by a panicking handler may be half updated,
/// so it is refused rather than used: the trade is quarantined, the others go on.
fn lock_trade_model(trade_model: &Mutex<TradeModel>) -> Result<MutexGuard<'_, TradeModel>> {
    trade_model.lock().map_err(|_| quarantined())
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

/// The longest trade id `InitTrade` takes, in bytes. Each id gets a row of the trade store that
/// outlives a restart, so its size is bounded; bisq2's ids are far shorter.
const MAX_TRADE_ID_LEN: usize = 256;

/// Whether trades may run on `network`. Only test networks: the daemon is not ready for real
/// coins yet.
///
/// Do not allow [`Network::Bitcoin`] until:
/// - the trade store of ADR-0004 is complete: a trade's state and the outbox survive a restart once
///   musigd runs with `--wallet-dir` (RP-03, WP-03), but the client cannot yet reconcile its view
///   with the daemon's (`ReconcileTrade` and the unreconciled gate of D7), so a store restored from
///   an older copy is not detected (no `StaleStore`, and nothing sets a `TradeErrorState` yet); a
///   retried call gets its stored response only within one run, as the step store is not in the
///   trade record (D3); closed trades are never erased and aborted setup rows never pruned (D10,
///   `SETUP_TTL`); and a migration makes no copy of the store first (D9);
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
///   (ADR-0005 D5); it still waits for the node, and no work package owns this yet (WP-07, which
///   was to, left it open);
/// - the reserved coins of an aborted, abandoned or lost trade can be released, by the daemon or
///   through an RPC (RP-04); no RPC unlocks a coin today;
/// - a replaced or dropped deposit is noticed, reported to the client, and its wallet record and
///   coin reservation released (RW-02);
/// - the client-supplied `swap_tx` of `CloseTrade` is no longer accepted in a release build
///   (SR-21);
/// - the daemon checks the deposit's confirmation before it releases a key share, or the protocol
///   ADR records that the client owns that check (BT-01);
/// - trade funding uses only confirmed coins and does not force in imported ones (RW-09), and trade
///   addresses are never handed out twice (RW-03, RW-04);
/// - the network of the Bitcoin Core node is checked against the wallet's;
/// - ADR-0001 open points 1 and 6 are signed off (Redirect Tx nSequence 1 and version 3), the
///   fee-bumping child of the Redirect Tx anchor is built as a TRUC child (version 3, at most 1000
///   vB), and the daemon checks at runtime that its node relays TRUC txs (Bitcoin Core 28+) and the
///   prepared tx fee floor (`protocol::fees::FEE_RATE_FLOOR`);
/// - a chain engine watches every open trade on the default compact-filter backend (ADR-0005 D3
///   (a)), not only behind `--chain-watch` on a Bitcoin Core node, and that backend gives
///   `PublishWarningTx` a relay floor, or the maintainers decide on a static one: without a floor
///   the step refuses every Warning Tx (`CHAIN_BACKEND_UNAVAILABLE`, WP-04b);
/// - the Redirect Tx can be fee-bumped by a CPFP child from a reserved coin (ADR-0003 D4 (e)); the
///   Warning Tx's child takes wallet coins (`PublishWarningTx`, RW-31);
/// - a peer's confirmed Warning Tx is answered by the chain watcher (WP-06) from every state, so
///   the known gaps of INV-0001-21 (b)(d) in `protocol::state` are closed (ADR-0004);
/// - a trade with a `TradeErrorState` refuses to sign our Warning Tx and a Custom Payout Tx
///   (INV-0004-10); nothing sets an error state yet, so this must land with the first code that
///   does (WP-06);
/// - bisq2 sends the Swap Tx outputs hash (`PartialSignaturesMessage` field 8, WP-10), without
///   which a buyer refuses every trade;
/// - the prepared fee rate is negotiated as ranges on the wire and checked by both daemons before
///   any nonce is used (ADR-0003 D2, INV-0003-03, WP-10): `protocol::fees::accept_peer_range` and
///   `check_accepted_rate` have no caller yet; of the budgets only the presigned one is enforced
///   (`compute_unsigned_prepared_txs`), not the deposit's;
/// - a driver posts the answer that `protocol::timelocks::choose_response` picks for a peer's
///   Warning Tx, and one re-bumps posted txs per block as the market and the deadline move
///   (`should_bump`, `bump_target`, WP-06, WP-10): the child of our Warning Tx is built once by
///   `PublishWarningTx` and not rebuilt, and the coins it locks are not released when it is dropped
///   (RP-04); a queued package whose child can no longer be mined (its coin spent by another
///   instance on the seed or reorged out, as a child may take a coin of one confirmation) goes out
///   as its parent alone only when the parent pays the relay floor, else it waits for a rebuilt
///   child (`BumpFee`, WP-10);
/// - a trade in its own Warning state whose Warning Tx is neither queued nor in a block (the step
///   stopped between its commit and its queue) is alerted on and resumed by the daemon (WP-06):
///   today only a retry of `PublishWarningTx` queues it;
/// - the fee cap of a re-signed Penalty Tx is decided (ADR-0003 D4 (d) caps a bump at
///   `BUMP_SPEND_CAP_BPS`, INV-0001-11 signs the Penalty at the cap rate) and enforced in
///   `sign_penalty_tx` before a bump driver calls it (WP-06, ADR-0003 open point 11);
/// - the claim lock C = 1440 ships only with the check that rejects a peer of another lock profile
///   before the nonce round (INV-0001-27) and the matching bump of bisq2's `MuSigProtocol.VERSION`
///   next to `TIMELOCK_PROFILE_DIGEST` (INV-0002-06): until then an old and a new daemon fail at
///   signature aggregation, safely but with no typed reason;
/// - the maintainers ratify the release-gated values of ADR-0002 and ADR-0003 (the lock profile,
///   the timing margins, the fee floor, cap, budgets and bump policy) and the deviation that the
///   daemon reads the fee estimate from its Bitcoin Core node until the client pushes it
///   (`SetFeeRateEstimate`, ADR-0003 D1); the bump target trusts that node's estimate and relay
///   floor up to the cap rate, as ADR-0003 open point 2 adopts no plausibility filter, and takes a
///   stale estimate as a lower bound for as long as the node fails, with no maximum age (D4 (d),
///   "the last known"); and a change of a profile's timing margins comes with a restore migration
///   or a per-record policy, as a stored trade whose locks do not fit the running binary's margins
///   is refused at load and then not watched (`crate::protocol::record`, until `degraded` mode);
/// - the trade flow shows users the presence the locks rest on (bisq2, WP-10): a trader is online,
///   with its node synced, within `C - 1 - response_margin` blocks of a peer's Warning Tx (about
///   nine days on mainnet), or the peer's Claim Tx can take the escrow; and a seller who goes away
///   after releasing its key share (message F) past `h_D + W` can lose the escrow or keep only the
///   Redirect Tx (ADR-0002).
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
            let trade_wallet = Arc::clone(self.trade_wallet()?);
            // The first precondition of ADR-0009 D3: STORE_LOCKED until the wallet is open.
            self.trades_ready().await?;
            if request.trade_id.is_empty() {
                return Err(
                    DaemonError::new(Reason::InvalidRequest, "trade id must not be empty")
                        .with_field("tradeId")
                        .into(),
                );
            }
            if request.trade_id.len() > MAX_TRADE_ID_LEN {
                return Err(DaemonError::new(
                    Reason::InvalidRequest,
                    format!("trade id must not be longer than {MAX_TRADE_ID_LEN} bytes"),
                )
                .with_field("tradeId")
                .into());
            }
            // A stored trade that is not served: an aborted setup is SETUP_ABORTED (ADR-0009 D4),
            // an unloadable record TRADE_QUARANTINED.
            if let Some(refused) = self.durable.unavailable(&request.trade_id) {
                return Err(refused);
            }
            let (steps, trade_models, durable) = (
                Arc::clone(&self.steps),
                Arc::clone(&self.trade_models),
                Arc::clone(&self.durable),
            );
            run_blocking(move || {
                // Checked before waiting for the wallet, and again under its lock, which every
                // init takes: so a concurrent init of the same id takes no key either.
                if let Some(response) = init_trade_replay(&steps, &trade_models, &request)? {
                    return Ok(response);
                }
                // TODO(RP-04): Nothing caps the number of trades.
                let mut wallet = Handle::current()
                    .block_on(trade_wallet.lock())
                    .map_err(|e| status_from(&e))?;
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
                let mut trade_model = TradeModel::new(
                    request.trade_id.clone(),
                    request.my_role.try_proto_into()?,
                    trade_wallet.network(),
                );
                trade_model.set_start_height(current_block_height);
                trade_model.init_my_key_shares(&mut *wallet)?;
                let my_key_shares = trade_model.my_key_shares()?;
                let response = PubKeySharesResponse {
                    buyer_output_pub_key_share: my_key_shares.buyer_payout.serialize().into(),
                    seller_output_pub_key_share: my_key_shares.seller_payout.serialize().into(),
                    multisig_script_key: my_key_shares.multisig_script.serialize().into(),
                    current_block_height,
                };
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
            let my_partial_signatures = trade_model.my_partial_signatures_on_peer_txs()?;

            Ok(my_partial_signatures.into())
        }).await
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
            let peers_deposit_psbt: Psbt = request
                .peers_deposit_psbt
                .ok_or_else(|| missing_field("peersDepositPsbt"))?
                .deposit_psbt
                .try_proto_into()?;
            // Broadcast before returning, as the client need not consume the stream. The task
            // is the runtime's, not the request's, so that a cancelled call cannot split the
            // broadcast from keeping the signatures the network accepted (INV-0009-11).
            // TODO(ADR-0005 D5): Return once the outbox entry is durable and submit in the
            //  background; the synchronous answer codes the tests pin change with it. No work
            //  package owns this yet: WP-07 left it open.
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
            let engine = self.chain_engine.as_ref().ok_or_else(|| {
                error::status(
                    Reason::IllegalState,
                    "no chain engine configured; start musigd with --chain-watch",
                )
            })?;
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
                return run_blocking(move || {
                    let trade_model = lock_trade_model(&trade_model)?;
                    let state = trade_model.state();
                    let status = if state == TradeState::Init || !durable.is_stored(&trade_id) {
                        "setup"
                    } else if durable.is_degraded(&trade_id) {
                        "degraded"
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
                        trade_id,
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
        self.handle_musig_request(request, move |request, trade_model| {
            if trade_model.am_buyer() {
                return Err(error::status(Reason::IllegalState, "operation only available for seller"));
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
        }).await
    }

    #[instrument(skip_all)]
    async fn close_trade(
        &self,
        request: Request<CloseTradeRequest>,
    ) -> Result<Response<CloseTradeResponse>> {
        let trade_id = request.get_ref().trade_id.clone();
        let engine = self.chain_engine.clone();
        let durable = Arc::clone(&self.durable);
        let response = self.handle_musig_wallet_request(request, move |request, trade_model, wallet| {
            let penalty_tx_fee_rate = request.penalty_tx_fee_rate.map(u64::check_in_signed_range).transpose()?;
            // Decoded before the first change to the trade, so that a malformed request leaves
            // it as it was.
            let peer_prv_key_share = request.my_output_peers_prv_key_share.try_proto_into()?;
            let swap_tx = request.swap_tx.try_proto_into()?;
            let closure_type = if let Some(peer_prv_key_share) = peer_prv_key_share {
                // Trader receives the private key share from a cooperative peer, closing our trade.
                trade_model.set_peer_private_key_share_for_my_output(peer_prv_key_share)?;
                Some(ClosureType::Cooperative)
            } else if let Some(swap_tx) = swap_tx {
                // Buyer supplies a signed swap tx to the Rust server, to close our trade. (Mainly for
                // testing -- normally the tx would be picked up from the bitcoin network by the server.)
                trade_model.recover_seller_private_key_share_for_buyer_output(&swap_tx)?;
                Some(ClosureType::Forced)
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
        let engine = self.chain_engine.clone().ok_or_else(|| {
            error::status(
                Reason::IllegalState,
                "no chain engine configured; start musigd with --chain-watch",
            )
        })?;
        // The market inputs of the target, read before the wallet and the trade are locked.
        let estimate = match &self.fee_estimator {
            Some(estimator) => estimator.estimate(Instant::now()).await.rate(),
            None => None,
        };
        let relay_floor = engine.relay_floor().await;
        let trade_id = request.get_ref().trade_id.clone();
        let durable = Arc::clone(&self.durable);
        let step_engine = Arc::clone(&engine);
        let response = self
            .handle_musig_wallet_request(request, move |request, trade_model, wallet| {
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
                // Decided before the state changes, so that a refusal leaves the trade as it was.
                let child = warning_child(presigned, target, relay_floor, || {
                    wallet.build_cpfp_child(&CpfpRequest {
                        parent: &own.tx,
                        own_vout: own.anchor_vout,
                        parent_fee: own.fee,
                        target,
                        funding: CpfpFunding::WalletCoins,
                        max_package_fee: fees::bump_spend_cap(own.spent),
                    })
                })?;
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
        // As for the forced close: broadcast after the step, again on every retry.
        let custom_payout_tx = decode_own_tx(&response.get_ref().custom_payout_tx)?;
        self.broadcast_closing_tx(trade_id, custom_payout_tx)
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
impl_musig_req!(PublishWarningTxRequest);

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

/// Whether the engine has seen `txid` spend one of the trade's watched outputs.
fn spent_by(status: &TradeChainStatus, txid: Txid) -> bool {
    status.spends.iter().any(|spend| spend.txid == txid)
}

/// The child our Warning Tx goes out with, if any, decided before the trade changes (RW-31,
/// ADR-0003 D4 (b)). None when the Warning Tx pays the target. A child that the wallet cannot fund
/// or that would pass the spend cap leaves the Warning Tx alone if it pays the relay floor, as a
/// node then takes it (ADR-0003 D4 (f)); nothing attaches a child later yet (`BumpFee`, WP-10).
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

/// Keeps the coins that the child of our Warning Tx spends besides the anchor from a later trade
/// or send while the child is unconfirmed. Locking a coin again changes nothing.
// TODO(RP-04): nothing releases these locks when the child is dropped and never confirms.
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

    impl MusigImpl {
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

    /// RD-26: a panic in a step answers the call instead of dropping the connection.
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

    /// RD-26, INV-0009-36 through a real step: a panicking handler answers `INTERNAL_ERROR`, its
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
        let replayed = tokio::time::timeout(
            within,
            musig.handle_musig_wallet_request(Request::new(request()), never),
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
            musig.handle_musig_wallet_request(Request::new(conflicting), never),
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
                fee_estimator: None,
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
                fee_estimator: None,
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
            steps: Arc::default(),
            trade_wallet: None,
            chain_engine: None,
            durable: Arc::default(),
            fee_estimator: None,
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
            steps: Arc::default(),
            trade_wallet: Some(Arc::new(FailingPublish(|_| anyhow::anyhow!("unused")))),
            chain_engine: Some(Arc::new(ChainEngine::new(
                Arc::new(NoChain),
                Arc::new(chain::mock::MockChain::new()),
                Arc::new(MemoryOutbox::default()),
                0,
            ))),
            durable: Arc::default(),
            fee_estimator: None,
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
            steps: Arc::default(),
            trade_wallet: None,
            chain_engine: Some(Arc::clone(&engine)),
            durable: Arc::default(),
            fee_estimator: None,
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
        };
        driver.sync_once().await.unwrap();
        let status = engine.subscribe(&trade_id).borrow().clone().unwrap();
        assert_eq!(status.deposit.confirmations, 11);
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
            fee_estimator: None,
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
            fee_estimator: None,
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
            steps: Arc::default(),
            trade_wallet: Some(Arc::new(TestTradeWallet::new(
                crate::protocol::trade_tests::TestWallet::funded(0),
            ))),
            chain_engine: Some(Arc::clone(&engine)),
            durable: Arc::default(),
            fee_estimator: None,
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
                fee_estimator: None,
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
        // RW-31: the Warning Tx, presigned at 2,500 sat/kwu, under a floor of 10,000.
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
        // A compact block filter backend takes packages but only answers `Relayed` or `Unknown`
        // (WP-04b). A package no peer fetched is an unknown outcome and stays queued; the retry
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
    async fn a_fresh_estimate_above_the_relay_floor_sets_the_rate_of_the_child() {
        // ADR-0003 D1 through the handler: a fresh estimate of 10,000 sat/kwu over a relay floor
        // of 2,000 makes the target; an estimator that has no answer leaves the floors.
        let (mut musig, _, _) = seller_to_post_a_warning(Some(kwu(2_000)), SPARE).await;
        musig.fee_estimator = Some(estimator(Some(kwu(10_000))));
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
        musig.fee_estimator = Some(estimator(None));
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
            musig.fee_estimator = Some(estimator(Some(estimate)));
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
                (Reason::IllegalState, "above their cap"),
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
            fee_estimator: None,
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
        assert_eq!(outbox.entries(), vec![], "final, so dropped");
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
            fee_estimator: None,
        };
        let again = rerun
            .publish_warning_tx(publish_warning())
            .await
            .unwrap()
            .into_inner();
        assert_eq!(again.warning_tx, response.warning_tx);
        assert_eq!(again.cpfp_child_tx, None);
        assert_eq!(outbox.entries(), vec![]);
        assert_eq!(posting.chain.submissions().len(), submitted);
        assert!(!wallet.lock().await.unwrap().is_utxo_locked(coin));
    }

    #[tokio::test]
    async fn a_warning_the_backend_does_not_take_stays_queued_and_the_retry_submits_it_again() {
        // After the commit a refusal of the backend, even one for the lock, is "maybe applied":
        // the trade is in its own Warning state and the package stays queued.
        let (musig, chain, outbox) = seller_to_post_a_warning(Some(kwu(10_000)), SPARE).await;
        for outcome in [
            chain::observe::BroadcastOutcome::NotYetValid { retry_at_tip: None },
            chain::observe::BroadcastOutcome::FeeTooLow,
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
        // RW-31 end to end: PublishWarningTx on a daemon whose chain engine is a Bitcoin Core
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
        }
        .sync_once()
        .await?;
        let musig = MusigImpl {
            trade_models,
            steps: Arc::default(),
            trade_wallet: Some(Arc::new(TestTradeWallet::new(seller.wallet))),
            chain_engine: Some(engine),
            durable: Arc::default(),
            fee_estimator: None,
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
            fee_estimator: None,
        };
        (musig, wallet)
    }

    #[tokio::test]
    async fn without_an_engine_a_forced_close_publishes_the_swap_tx_on_every_call() {
        // RW-24, ADR-0005 D8: the engine is optional. Without one nothing resubmits a closing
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

    #[tokio::test]
    async fn without_an_engine_a_custom_close_publishes_the_custom_payout_tx_on_every_call() {
        let mut trade = crate::protocol::trade_tests::Trade::set_up(true).unwrap();
        for trader in [&mut trade.buyer, &mut trade.seller] {
            let model = &mut trader.model;
            model
                .set_sellers_custom_payout_amount_excluding_fee(Amount::from_sat(100_000))
                .unwrap();
            model
                .set_custom_payout_tx_fee_rate(FeeRate::from_sat_per_kwu(1_000))
                .unwrap();
            model.compute_custom_payout_tx().unwrap();
            model.sign_custom_payout_psbt(&mut trader.wallet).unwrap();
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
        let signed_custom_tx = {
            let model = model.lock().unwrap();
            assert!(model.is_closed(), "closed before the broadcast");
            model.signed_custom_payout_tx().unwrap()
        };
        let retried = musig
            .custom_close_trade(close())
            .await
            .unwrap()
            .into_inner();
        let custom_tx: Transaction = consensus::deserialize(&retried.custom_payout_tx).unwrap();
        assert_eq!(custom_tx, signed_custom_tx);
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
