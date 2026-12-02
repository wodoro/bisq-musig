//! Keeps the trades of the `Musig` service in the trade store (ADR-0004): opens the store once
//! the wallet is open, reloads every trade, and commits a trade's model after each step, before
//! its response leaves. Without a data directory the trades live in memory only, as in tests.
//!
//! Commit rule (D3): a step that leaves the trade past `Init` commits the encoded record if it
//! changed. A step that fails on a trade with a committed record is undone: the model is reloaded
//! from that record, so memory is never ahead of disk and a corrected retry finds no half-applied
//! step. A received peer share for our payout is the one exception: it is kept across the reload
//! and committed (INV-0004-22, "no error and no reload discards it"), and `CloseTrade` commits it
//! in a step of its own before it tries a transition. If a commit fails, the step fails, so no
//! payload of an uncommitted state leaves, and the model is reloaded the same way.
//! `Init` is not stored beyond a setup row with no secret: its unused secret nonces cannot be
//! stored, so a restart aborts the setup (D5). The row lists the coins that the setup locked, once
//! a step locked them, so that whatever aborts the setup (a restart, the client, `SETUP_TTL`)
//! releases them. A model past `Init` with no committed record cannot be reloaded, as its nonces
//! are spent: it is committed as it stands, and if that fails it stays uncommitted until a later
//! call commits it.
//!
//! Release rule of an aborted setup: the abort is on disk first and its row keeps the coins until
//! the wallet unlocked them, so a lock that a crash or a failed unlock leaves is still listed; the
//! row is emptied only then. A coin that a loaded trade's deposit or a queued tx spends is never
//! unlocked. After a restart the coins of a row that was still a setup are released (they stayed
//! locked since the setup took them, so no other trade can hold them), and those an aborted row
//! still lists only when every row and outbox entry loaded, as a coin released before may since
//! be another trade's.
//!
//! A load whose abort of a setup row fails goes on all the same, as the defence of the other
//! trades must not wait for the disk: the setup is not served, its coins stay locked, and the
//! abort is written again until it is on disk.
//!
//! Restart rule: the store loads without the wallet, so a sync that holds the wallet delays no
//! watch, resubmission or answer that needs none. The coin steps of the restart wait for the first
//! use of the wallet, which runs them before anything else ([`DurableTrades::reconcile`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use bdk_wallet::bitcoin::{Network, OutPoint, consensus};
use chain::observe::Submission;
use futures_util::future::BoxFuture;
use prost::Message as _;
use protocol::chain_watch::{FINAL_DEPTH, SpendClass};
use protocol::state::{TradeErrorState, TradeState};
use tonic::Status;
use tracing::{debug, error, info, warn};
use wallet::error::WalletErrorKind;
use wallet::protocol_wallet_api::ProtocolWalletApi;
use zeroize::Zeroizing;

use crate::bmp_wallet_service::{PaymentGate, PaymentHeld, WalletNotOpen};
use crate::chain_driver::RESERVE_RELEASED_LOG;
use crate::chain_engine::{ChainEngine, Outbox as _, OutboxEntry};
use crate::error::{self, DaemonError, Reason};
use crate::pb::trade_store as pb;
use crate::protocol::{TradeModel, TradeModelMemoryStore, TradeModelStore as _};
use crate::runtime::blocking;
use crate::trade_store::{
    RowStatus, StoreError, StoreOutbox, StoredTrade, TradeRow, TradeStore, UnreadableRow,
};
use crate::trade_wallet::{TradeWallet, TradeWalletGuard, WaitDeadline, lock_by};

const STORE_LOCKED: &str = "the trade store is locked: open the wallet first";
const STORE_FAILURE: &str = "trade store failure";

/// The least time between two retries of a store that does not sync. Each retry is a write
/// transaction with its syncs, which on a failing disk can take seconds while it holds the store's
/// one connection, so a commit or an outbox write waits behind it: a few seconds leave the
/// connection free most of the time, and a disk that recovers serves calls again soon after. The
/// chain driver, which retries where an engine runs, ticks every 10 s by default, so this bounds
/// only shorter ticks and the calls that retry without an engine.
pub(crate) const STORE_RETRY_INTERVAL: Duration = Duration::from_secs(5);

/// Why a stored trade is not served.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Unavailable {
    /// A setup that a restart, the client or `SETUP_TTL` ended (D5).
    Aborted,
    /// A record that does not load (D3, `quarantined`: nothing runs for it).
    Unloadable,
}

impl Unavailable {
    /// The wire name of `GetTradeStatus`.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Aborted => "aborted",
            Self::Unloadable => "unloadable",
        }
    }

    /// `SETUP_ABORTED` for an aborted setup (ADR-0009 D4); `TRADE_QUARANTINED`, cause "record
    /// undecodable", for a row or record that does not load (ADR-0009 D3, ADR-0004 D3).
    fn status(self) -> Status {
        match self {
            Self::Aborted => error::status(
                Reason::SetupAborted,
                "the trade setup was aborted; start a new trade",
            ),
            Self::Unloadable => quarantined("the trade's stored record cannot be loaded"),
        }
    }
}

fn quarantined(message: &'static str) -> Status {
    DaemonError::new(Reason::TradeQuarantined, message)
        .with_cause("record undecodable")
        .into()
}

/// The last committed record of one trade.
struct Committed {
    state_seq: u64,
    /// `None` for a setup row.
    record: Option<Zeroizing<Vec<u8>>>,
    /// The `SetupRecord` last written to a setup row; empty for other rows.
    setup_record: Vec<u8>,
}

/// What an abort's release of a setup's coins did (D5).
#[derive(Debug, Default, Eq, PartialEq)]
pub(crate) struct Released {
    /// The coins this release unlocked.
    pub(crate) released: Vec<OutPoint>,
    /// The coins that stay locked: the wallet refused the unlock, or a trade's coins could not
    /// be read. Retried by [`DurableTrades::retry_releases`].
    pub(crate) pending: Vec<OutPoint>,
}

/// The coin steps that a load leaves to the first use of the wallet.
struct Reconciliation {
    store: Arc<TradeStore>,
    /// The coins that aborted rows of an earlier run still list, released as every row and
    /// outbox entry loaded; empty otherwise.
    leftovers: Vec<(String, Vec<OutPoint>)>,
    /// Whether every row and outbox entry loaded, so that a stray lock can be told from a trade's.
    all_loaded: bool,
}

/// What a reload found besides the served trades.
#[derive(Default)]
struct Reloaded {
    /// Whether every row loaded.
    all_loaded: bool,
    /// The coins still listed by rows that an earlier run aborted.
    leftovers: Vec<(String, Vec<OutPoint>)>,
}

/// Paces the retries of a sync that failed: one at a time, at most one per
/// [`STORE_RETRY_INTERVAL`].
#[derive(Default)]
struct RetryPace {
    /// When the last sync started; held while one runs.
    last: Mutex<Option<Instant>>,
    /// How far tests moved the clock on; zero otherwise.
    skew: Mutex<Duration>,
    /// The syncs so far.
    syncs: AtomicUsize,
}

impl RetryPace {
    fn now(&self) -> Instant {
        Instant::now() + *lock(&self.skew)
    }

    /// The turn to retry, held until the retry ends: `None` while another runs, or within
    /// [`STORE_RETRY_INTERVAL`] of the start of the last sync.
    fn turn(&self) -> Option<MutexGuard<'_, Option<Instant>>> {
        let mut last = match self.last.try_lock() {
            Ok(last) => last,
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
            Err(TryLockError::WouldBlock) => return None,
        };
        let now = self.now();
        if last.is_some_and(|last| now.saturating_duration_since(last) < STORE_RETRY_INTERVAL) {
            return None;
        }
        *last = Some(now);
        Some(last)
    }

    /// The turn of the load's sync, which starts the interval to the first retry.
    fn first(&self) -> MutexGuard<'_, Option<Instant>> {
        let mut last = lock(&self.last);
        *last = Some(self.now());
        last
    }

    /// Syncs `store`, in a turn.
    fn sync(
        &self,
        _turn: &MutexGuard<'_, Option<Instant>>,
        store: &TradeStore,
    ) -> Result<(), StoreError> {
        self.syncs.fetch_add(1, Ordering::SeqCst);
        store.sync()
    }
}

/// Whether the trade store is loaded, for a use of the wallet that must wait for the coin steps
/// of a start ([`DurableTrades::reconcile`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StoreState {
    /// No store is kept, here or on this network, so no coin step is ever pending.
    NotKept,
    /// A store is kept and not loaded yet; `failed` once a load failed, until one succeeds.
    Loading {
        failed: bool,
    },
    Loaded,
}

/// The [`PaymentGate`] of the trade wallet: a payment loads the trade store and runs the coin
/// steps of a start first, as a use of the wallet by the trades does.
pub(crate) struct TradeCoins {
    pub(crate) durable: Arc<DurableTrades>,
    pub(crate) models: Arc<TradeModelMemoryStore>,
    /// The trade wallet's network.
    pub(crate) network: Network,
}

impl PaymentGate for TradeCoins {
    fn prepare<'a>(&'a self, wallet: &'a dyn TradeWallet) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if let Err(e) = self.durable.load(&self.models, wallet).await {
                debug!(error = %e.message(), "A payment finds the trade store not loaded.");
            }
        })
    }

    fn settle(&self, wallet: &mut (dyn ProtocolWalletApi + Send)) -> Result<(), PaymentHeld> {
        match self.durable.store_state(self.network) {
            StoreState::NotKept => return Ok(()),
            StoreState::Loading { failed: true } => return Err(PaymentHeld::StoreFailure),
            StoreState::Loading { failed: false } => return Err(PaymentHeld::NotReady),
            StoreState::Loaded => {}
        }
        // A restore that still recovers refuses every payment itself, with its own reason.
        if wallet.is_recovering() {
            return Ok(());
        }
        // Its writes wait for the disk.
        blocking(|| self.durable.reconcile(&self.models, wallet));
        // Cannot fail: a reconcile on a wallet that does not recover takes the steps, and a load
        // arms them only while no store is set, which `Loaded` rules out.
        debug_assert!(
            !self.durable.reconcile_pending(),
            "the coin steps ran before the payment"
        );
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct DurableTrades {
    /// The data directory of the store; `None` keeps the trades in memory only.
    dir: Option<PathBuf>,
    outbox: Option<Arc<StoreOutbox>>,
    engine: OnceLock<Arc<ChainEngine>>,
    store: Mutex<Option<Arc<TradeStore>>>,
    /// Held while the store opens, so that it opens and reloads once.
    opening: tokio::sync::Mutex<()>,
    /// The coin steps of the load, until the first use of the wallet runs them.
    /// Taken before `store` where both are held, as `load` sets the store under it.
    reconciliation: Mutex<Option<Reconciliation>>,
    committed: Mutex<BTreeMap<String, Committed>>,
    /// Stored trades that are not served, with the reason.
    // TODO(prune unavailable entries): never pruned, like the aborted rows (ADR-0004 D10): one
    // entry per setup that a taker starts, so a cheap cycle of aborted setups grows it for the
    // life of the process.
    unavailable: Mutex<BTreeMap<String, Unavailable>>,
    /// Whether the trade id of a stored row cannot be read: it may be any that this run does not
    /// know, so every such id is [`Unavailable::Unloadable`]. A new trade under it would take the
    /// place of the stored one.
    unnamed_row: AtomicBool,
    /// The last reason the store did not open, logged once rather than at every try.
    open_failure: Mutex<Option<String>>,
    /// Whether the store loaded while its sync failed: a row it read may not be durable yet, so
    /// no client call is served until a sync succeeds, while the driver watches the trades and
    /// sends their queued txs again.
    unsynced: AtomicBool,
    /// Paces the retries of the sync.
    retries: RetryPace,
    /// Served trades that a reload left without a part of their defence: one whose chain watch
    /// could not be set up, or whose stored outbox entry does not load and is not sent.
    degraded: Mutex<BTreeSet<String>>,
    /// The trades of the stored outbox entries that do not load, `None` for one whose trade cannot
    /// be told. Such an entry may spend the Redirect reserve of its trade.
    unloaded_entries: Mutex<BTreeSet<Option<String>>>,
    /// Trades whose stored row was not the known one at the last read of their status, each logged
    /// once rather than at every read.
    in_doubt: Mutex<BTreeSet<String>>,
    /// Aborted setups whose release is not complete, with the coins still locked; an empty list
    /// is one whose row could not be emptied yet (D5).
    releases: Mutex<BTreeMap<String, Vec<OutPoint>>>,
    /// Coins that aborted rows of an earlier run still list, held back by the release rule as a
    /// row or outbox entry did not load: reported as pending, released by no call of this run.
    held_back: Mutex<BTreeMap<String, Vec<OutPoint>>>,
    /// Setups that a load aborted in memory but could not abort on disk, as on a full disk, with
    /// the coins that their rows list. Their coins stay locked, as their rows are still setups,
    /// and the abort is written again with the retries of the sync ([`Self::settled`]); once it is
    /// on disk the coins go to their release.
    unaborted: Mutex<BTreeMap<String, Vec<OutPoint>>>,
}

impl DurableTrades {
    /// Trades kept in the store in `dir`, whose engine (if any) uses `outbox`.
    pub(crate) fn in_dir(dir: PathBuf, outbox: Arc<StoreOutbox>) -> Self {
        Self {
            dir: Some(dir),
            outbox: Some(outbox),
            ..Self::default()
        }
    }

    /// The engine that watches the reloaded trades; set before the store opens.
    pub(crate) fn set_engine(&self, engine: Arc<ChainEngine>) {
        if self.engine.set(engine).is_err() {
            warn!("The trade store already has a chain engine.");
        }
    }

    pub(crate) fn store(&self) -> Option<Arc<TradeStore>> {
        lock(&self.store).clone()
    }

    /// Whether the store is kept for a trade wallet on `network`, and loaded.
    pub(crate) fn store_state(&self, network: Network) -> StoreState {
        if self.dir.is_none() || !crate::server::trades_allowed_on(network) {
            StoreState::NotKept
        } else if self.store().is_some() {
            StoreState::Loaded
        } else {
            StoreState::Loading {
                failed: lock(&self.open_failure).is_some(),
            }
        }
    }

    /// Opens the store and reloads its trades into `models`, once, without the wallet: the trades
    /// are served and watched and the outbox is restored, and the coin steps wait for the first
    /// use of the wallet ([`Self::reconcile`]). `UNAVAILABLE` until the wallet is open
    /// (`StoreLocked` of D2); a store that cannot be opened is `INTERNAL`. Past the key it does
    /// not await, so a caller that gives up cannot stop it half way.
    ///
    /// A store whose sync fails is loaded all the same, as the defence of its trades must not
    /// wait for the disk, and this is `STORE_FAILURE` until a retry of the sync succeeds
    /// ([`Self::settled`]).
    pub(crate) async fn load(
        &self,
        models: &TradeModelMemoryStore,
        wallet: &dyn TradeWallet,
    ) -> Result<(), Status> {
        self.load_as(models, wallet, false).await
    }

    /// [`Self::load`] for the chain driver's tick: where a chain engine runs, only this retries
    /// a sync that failed ([`Self::settled`]).
    pub(crate) async fn load_by_driver(
        &self,
        models: &TradeModelMemoryStore,
        wallet: &dyn TradeWallet,
    ) -> Result<(), Status> {
        self.load_as(models, wallet, true).await
    }

    async fn load_as(
        &self,
        models: &TradeModelMemoryStore,
        wallet: &dyn TradeWallet,
        by_driver: bool,
    ) -> Result<(), Status> {
        let Some(dir) = &self.dir else {
            return Ok(());
        };
        // Where trades are refused, nothing is created in the operator's directory.
        if !crate::server::trades_allowed_on(wallet.network()) {
            return Ok(());
        }
        if let Some(store) = self.store() {
            return self.settled(&store, by_driver);
        }
        let _opening = self.opening.lock().await;
        if let Some(store) = self.store() {
            return self.settled(&store, by_driver);
        }
        let key = wallet.trade_store_key().await.map_err(|e| {
            if e.downcast_ref::<WalletNotOpen>().is_some() {
                store_locked()
            } else {
                self.open_failed(&format!("no trade store key: {e}"));
                error::status(Reason::StoreFailure, STORE_FAILURE)
            }
        })?;
        let fail = |e: StoreError| {
            self.open_failed(&e.to_string());
            store_status(&e)
        };
        // The key setup, pragma checks and the reload's reads and writes wait for the disk.
        let store = Arc::new(blocking(|| TradeStore::open(dir, &key)).map_err(fail)?);
        drop(key);
        let synced = self.retries.sync(&self.retries.first(), &store);
        match &synced {
            Ok(()) => self.unsynced.store(false, Ordering::SeqCst),
            Err(e) if !self.unsynced.swap(true, Ordering::SeqCst) => error!(
                error = %e,
                "The trade store does not sync, so a stored row may not be durable yet: its \
                 trades are loaded and watched and their queued txs sent again, but no trade call \
                 is served until a sync succeeds."
            ),
            Err(e) => debug!(error = %e, "The trade store still does not sync."),
        }
        let reloaded = blocking(|| self.reload(&store, models, wallet)).map_err(fail)?;
        let mut all_entries_loaded = true;
        if let Some(outbox) = &self.outbox {
            let restored = blocking(|| outbox.attach(Arc::clone(&store))).map_err(fail)?;
            if let Some(engine) = self.engine.get() {
                engine.restore(&restored.entries);
            }
            info!(
                entries = restored.entries.len(),
                damaged_of_trades = restored.damaged.len(),
                set_aside_of_trades = restored.set_aside.len(),
                "Outbox entries restored."
            );
            all_entries_loaded = restored.all_loaded();
            let unloaded = restored.damaged.union(&restored.set_aside);
            lock(&self.unloaded_entries).extend(unloaded.cloned());
            lock(&self.degraded).extend(restored.damaged.into_iter().flatten());
        }
        let all_loaded = reloaded.all_loaded && all_entries_loaded;
        let leftovers = if all_loaded {
            reloaded.leftovers
        } else {
            let coins: usize = reloaded.leftovers.iter().map(|(_, c)| c.len()).sum();
            if coins > 0 {
                warn!(
                    coins,
                    "Coins that aborted setups still list stay locked until a restart at which \
                     every row and outbox entry loads: one may since be another trade's."
                );
            }
            lock(&self.held_back).extend(reloaded.leftovers);
            vec![]
        };
        // The store's presence tells every caller that the load is done, and a use of the wallet
        // that finds it loaded takes the coin steps' mutex next. Both are set under that mutex,
        // so such a use finds the coin steps too, in whichever order the two are set.
        let mut pending = lock(&self.reconciliation);
        *pending = Some(Reconciliation {
            store: Arc::clone(&store),
            leftovers,
            all_loaded,
        });
        *lock(&self.store) = Some(store);
        drop(pending);
        *lock(&self.open_failure) = None;
        synced.map_err(|e| store_status(&e))
    }

    /// Ok once the loaded store has synced since its open. While it has not, or while a setup
    /// abort that the load could not write is left, they are retried by the chain driver's tick
    /// where a chain engine runs, and by any call otherwise: never by a client call ahead of the
    /// driver's commits and outbox writes. A retry runs one at a time and at most once per
    /// [`STORE_RETRY_INTERVAL`]; every other call answers at once, without touching the disk,
    /// `STORE_FAILURE` while the store has not synced.
    fn settled(&self, store: &TradeStore, by_driver: bool) -> Result<(), Status> {
        if !self.unsynced.load(Ordering::SeqCst) && lock(&self.unaborted).is_empty() {
            return Ok(());
        }
        let may_retry = by_driver || self.engine.get().is_none();
        if let Some(turn) = may_retry.then(|| self.retries.turn()).flatten() {
            self.retry(&turn, store);
        }
        if self.unsynced.load(Ordering::SeqCst) {
            return Err(error::status(Reason::StoreFailure, STORE_FAILURE));
        }
        Ok(())
    }

    /// The sync if it failed, and then the setup aborts that the load could not write.
    fn retry(&self, turn: &MutexGuard<'_, Option<Instant>>, store: &TradeStore) {
        if self.unsynced.load(Ordering::SeqCst) {
            if let Err(e) = self.retries.sync(turn, store) {
                debug!(error = %e, "The trade store still does not sync.");
                return;
            }
            if self.unsynced.swap(false, Ordering::SeqCst) {
                info!("The trade store synced: trade calls are served again.");
            }
        }
        self.retry_aborts(store);
    }

    /// Writes the aborts that the load could not, as [`Self::abort_setup`] does: once one is on
    /// disk, its coins go to the release ([`Self::retry_releases`]). A row that is neither a
    /// setup nor aborted any more keeps its coins held back for this run.
    fn retry_aborts(&self, store: &TradeStore) {
        let pending: Vec<_> = lock(&self.unaborted)
            .iter()
            .map(|(id, coins)| (id.clone(), coins.clone()))
            .collect();
        for (trade_id, coins) in pending {
            // A row already `aborted` is of a failed write that was applied: written again, as
            // its sync may have failed.
            let written = match store.abort_setup(&trade_id) {
                Ok(false) => store.rewrite_abort(&trade_id),
                written => written,
            };
            match written {
                Ok(true) => {
                    info!(
                        trade_id,
                        "A trade setup that the restart aborted is aborted on disk now."
                    );
                    lock(&self.unaborted).remove(&trade_id);
                    if !coins.is_empty() {
                        lock(&self.releases).insert(trade_id, coins);
                    }
                }
                Ok(false) => {
                    error!(
                        trade_id,
                        "The row of a trade setup that the restart aborted is no longer a setup: \
                         another daemon may use this directory. Its coins stay locked."
                    );
                    lock(&self.unaborted).remove(&trade_id);
                    lock(&self.held_back).insert(trade_id, coins);
                }
                Err(e) => debug!(trade_id, error = %e, "A setup abort is still not written."),
            }
        }
    }

    /// The trades whose coins no call of this run releases yet, with those coins: held back by
    /// the release rule, or of a setup whose abort is not on disk.
    fn kept_coins(&self) -> BTreeMap<String, Vec<OutPoint>> {
        let mut kept = lock(&self.held_back).clone();
        kept.extend(lock(&self.unaborted).clone());
        kept
    }

    /// Moves the clock of the sync's retries on by [`STORE_RETRY_INTERVAL`].
    #[cfg(test)]
    pub(crate) fn pass_store_retry_interval(&self) {
        *lock(&self.retries.skew) += STORE_RETRY_INTERVAL;
    }

    /// How many syncs of the store this ran.
    #[cfg(test)]
    pub(crate) fn store_syncs(&self) -> usize {
        self.retries.syncs.load(Ordering::SeqCst)
    }

    /// [`Self::load`], then the coin steps in the wallet as its first use would run them; a
    /// wallet that is not available leaves them pending.
    #[cfg(test)]
    pub(crate) async fn open(
        &self,
        models: &TradeModelMemoryStore,
        wallet: &dyn TradeWallet,
    ) -> Result<(), Status> {
        self.load(models, wallet).await?;
        if self.reconcile_pending() {
            if let Ok(mut guard) = wallet.lock().await {
                self.reconcile(models, &mut *guard);
            }
        }
        Ok(())
    }

    /// The coin steps of a restart, once per load, in `wallet`, which the caller holds: the coins
    /// of queued CPFP children and our inputs of the served trades' Deposit Txs are locked again,
    /// the lost holds of live trades' Redirect reserves taken again, the coins of the setups that
    /// the load aborted released (with the leftovers of an earlier run's aborted rows if every row
    /// and entry loaded), and then, if every row and entry loaded, every stray lock. Every use of
    /// the wallet by the trades runs it first ([`Self::lock_reconciled`], the chain driver's wallet
    /// phase), so no coin of a live trade is selected, locked or released before it. The steps read
    /// the outbox and the trades with the wallet held, not as the load found them, since a sync may
    /// have queued a tx or released a reserve meanwhile. A coin whose step fails is left to the
    /// next restart, and a release that fails to [`Self::retry_releases`]. A wallet that still
    /// recovers from a restore leaves the steps pending.
    ///
    /// Lock order: the caller holds the wallet and no trade model; the steps lock one trade model
    /// at a time, and the short mutex of the pending steps only to take them.
    pub(crate) fn reconcile(
        &self,
        models: &TradeModelMemoryStore,
        wallet: &mut dyn ProtocolWalletApi,
    ) {
        // A restore that has not found its coins yet refuses to lock them, and would only find
        // them unlocked: the steps wait for a use after its recovery.
        if wallet.is_recovering() {
            return;
        }
        let Some(Reconciliation {
            store,
            leftovers,
            all_loaded,
        }) = lock(&self.reconciliation).take()
        else {
            return;
        };
        let exposed = trades_without_their_key(models, wallet);
        if !exposed.is_empty() {
            error!(
                trade_ids = ?exposed,
                "The wallet holds no trade key while trades are live, as after a restore from seed \
                 words over a kept trade store, which is unsupported: a new address or a new \
                 trade's key can take an index that a live trade uses, and a payout far past the \
                 last used address is not seen. Nothing reserves their indices again: finish these \
                 trades before handing out an address or starting a trade."
            );
        }
        lock_queued_child_coins(&self.queued(), wallet);
        lock_deposit_inputs(models, wallet, self.engine.get().map(Arc::as_ref));
        restore_reserve_holds(models, wallet);
        // Every abort runs this first, so every pending release is of a setup that the load
        // aborted.
        let setups: Vec<_> = lock(&self.releases)
            .iter()
            .map(|(id, coins)| (id.clone(), coins.clone()))
            .collect();
        for (trade_id, coins) in setups.into_iter().chain(leftovers) {
            self.release_coins(Some(&*store), wallet, models, &trade_id, coins);
        }
        if all_loaded {
            release_stray_coin_locks(models, &self.queued(), &self.kept_coins(), wallet);
        }
    }

    /// Whether a load left its coin steps to the first use of the wallet.
    pub(crate) fn reconcile_pending(&self) -> bool {
        lock(&self.reconciliation).is_some()
    }

    /// Waits for the wallet as [`lock_by`] does, for a use by the trades, and runs the coin steps
    /// of a restart first if they are pending ([`Self::reconcile`]). Blocks its thread, which
    /// must be one of the blocking pool; the caller holds no trade model.
    pub(crate) fn lock_reconciled<'a>(
        &self,
        models: &TradeModelMemoryStore,
        wallet: &'a dyn TradeWallet,
        deadline: WaitDeadline,
        trade_id: Option<&str>,
    ) -> Result<TradeWalletGuard<'a>, Status> {
        let mut guard = lock_by(wallet, deadline, trade_id)?;
        self.reconcile(models, &mut *guard);
        Ok(guard)
    }

    /// The entries of the outbox as they stand.
    fn queued(&self) -> Vec<OutboxEntry> {
        self.outbox
            .as_ref()
            .map(|outbox| outbox.entries())
            .unwrap_or_default()
    }

    /// Logs why the store did not open: at `error` the first time, and at `debug` while the same
    /// reason repeats at each later call or driver tick. Returns whether it logged at `error`.
    fn open_failed(&self, reason: &str) -> bool {
        let mut last = lock(&self.open_failure);
        if last.as_deref() == Some(reason) {
            debug!(reason, "The trade store still does not open.");
            false
        } else {
            error!(
                reason,
                "The trade store does not open, so no stored trade is loaded, watched or sent \
                 again until it does."
            );
            *last = Some(reason.to_owned());
            true
        }
    }

    /// Loads every row: a setup becomes aborted, a live trade is served again and watched from
    /// its start height, and a row that cannot be read is left as it is, with its trade not
    /// served. Returns whether every row loaded, and the coins that setup rows list. A trade that
    /// an earlier, failed open already loaded is skipped, so a retry loads and watches each trade
    /// once.
    fn reload(
        &self,
        store: &TradeStore,
        models: &TradeModelMemoryStore,
        wallet: &dyn TradeWallet,
    ) -> Result<Reloaded, StoreError> {
        let mut reloaded = Reloaded {
            all_loaded: true,
            ..Reloaded::default()
        };
        let mut unnamed_row = false;
        let mut misplaced = vec![];
        let rows = store.trades()?;
        // Those that an earlier, failed open refused; no call was served since.
        lock(&self.unavailable).clear();
        for row in rows {
            let row = match row {
                Ok(row) => row,
                Err(row) => {
                    unnamed_row |= row.trade_id.is_none();
                    reloaded.all_loaded &= self.refuse_row(row, models);
                    continue;
                }
            };
            let trade_id = row.trade_id.clone();
            if models.get_trade_model(&trade_id).is_some() {
                continue;
            }
            match row.status {
                RowStatus::Live => match TradeModel::decode_record(&row.record) {
                    Ok(model)
                        if model.trade_id() == trade_id && model.network() == wallet.network() =>
                    {
                        if !self.track(&model) {
                            lock(&self.degraded).insert(trade_id.clone());
                            reloaded.all_loaded = false;
                        }
                        if !model.fits_network_margins() {
                            warn!(
                                trade_id,
                                "The trade's locks miss this binary's margins: degraded."
                            );
                            lock(&self.degraded).insert(trade_id.clone());
                        }
                        lock(&self.committed).insert(
                            trade_id.clone(),
                            Committed {
                                state_seq: row.state_seq,
                                record: Some(row.record),
                                setup_record: vec![],
                            },
                        );
                        info!(trade_id, state = %model.state(), "Trade reloaded.");
                        models.add_trade_model(model);
                    }
                    loaded => {
                        let reason = match loaded {
                            Ok(model) => {
                                misplaced.push(model.trade_id().to_owned());
                                "another trade id or network".to_owned()
                            }
                            Err(e) => e.to_string(),
                        };
                        self.refuse(trade_id, "record", &reason);
                        reloaded.all_loaded = false;
                    }
                },
                RowStatus::Setup | RowStatus::Aborted => {
                    match setup_coins(&row.record) {
                        Some(coins) if row.state_seq == 0 => {
                            self.reload_setup(store, row, coins, &mut reloaded);
                        }
                        coins => {
                            // Not aborted, as it may be a live trade's row whose status was
                            // damaged: only a commit past `Init` raises the number.
                            let column = coins.map_or("record", |_| "state_seq");
                            self.refuse(trade_id, column, "not a setup's");
                            reloaded.all_loaded = false;
                        }
                    }
                }
            }
        }
        self.unnamed_row.store(unnamed_row, Ordering::SeqCst);
        // The trade of a record in another trade's row is not answered as unknown either, unless
        // it has a row of its own.
        for trade_id in misplaced {
            let known = models.get_trade_model(&trade_id).is_some()
                || lock(&self.unavailable).contains_key(&trade_id);
            if !known {
                self.refuse(trade_id, "trade_id", "its record is in another trade's row");
            }
        }
        Ok(reloaded)
    }

    /// Aborts a row that is still a setup and keeps its `coins` for their release. An abort that
    /// fails leaves the setup aborted in memory only, with its coins kept locked, until a retry
    /// writes it ([`Self::retry_aborts`]): the load goes on.
    fn reload_setup(
        &self,
        store: &TradeStore,
        row: StoredTrade,
        coins: Vec<OutPoint>,
        reloaded: &mut Reloaded,
    ) {
        let trade_id = row.trade_id;
        if row.status == RowStatus::Setup {
            // Kept at once, so that a load that fails after this abort leaves the coins to the
            // next one, which reads the row as aborted. No release runs before a load succeeds.
            match store.abort_setup(&trade_id) {
                Ok(true) => {
                    lock(&self.unaborted).remove(&trade_id);
                    if !coins.is_empty() {
                        lock(&self.releases).insert(trade_id.clone(), coins);
                    }
                    info!(trade_id, "Trade setup aborted by the restart.");
                }
                Ok(false) => error!(
                    trade_id,
                    "A trade setup went on while it was being aborted: another daemon may use \
                     this directory."
                ),
                Err(e) => {
                    // The write may have been applied all the same: the retry finds the row
                    // aborted then, and writes it again.
                    error!(
                        trade_id,
                        error = %e,
                        "The restart's abort of a trade setup is not written: the setup is not \
                         served, and its coins stay locked until a retry writes the abort."
                    );
                    lock(&self.unaborted).insert(trade_id.clone(), coins);
                }
            }
        } else if !coins.is_empty()
            && !lock(&self.releases).contains_key(&trade_id)
            && !lock(&self.unaborted).contains_key(&trade_id)
        {
            reloaded.leftovers.push((trade_id.clone(), coins));
        }
        lock(&self.unavailable).insert(trade_id, Unavailable::Aborted);
    }

    /// Serves the trade of a row that cannot be read to no call, and leaves the row as it is.
    /// Returns whether an earlier, failed open loaded the trade, which then goes on.
    fn refuse_row(&self, row: UnreadableRow, models: &TradeModelMemoryStore) -> bool {
        let Some(trade_id) = row.trade_id else {
            error!(
                rowid = row.rowid,
                column = row.column,
                "The trade id of a stored trade cannot be read: the trade is not loaded, and no \
                 new trade is set up, as it may have the same id."
            );
            return false;
        };
        let loaded = models.get_trade_model(&trade_id).is_some();
        if !loaded {
            self.refuse(trade_id, row.column, "malformed");
        }
        loaded
    }

    fn refuse(&self, trade_id: String, column: &str, reason: &str) {
        error!(trade_id, column, reason, "A stored trade cannot be loaded.");
        lock(&self.unavailable).insert(trade_id, Unavailable::Unloadable);
    }

    /// Has the engine watch a reloaded trade from its start height, less the blocks a reorg may
    /// have moved: the deposit may be in a block mined while the daemon was down. Returns
    /// false if the trade has no watch it should have.
    fn track(&self, model: &TradeModel) -> bool {
        let Some(engine) = self.engine.get() else {
            return true;
        };
        let start = model.start_height().saturating_sub(FINAL_DEPTH - 1);
        match model.tracked_trade(start) {
            Ok(tracked) => {
                engine.track(model.trade_id(), tracked);
                true
            }
            Err(e) => {
                error!(trade_id = model.trade_id(), error = %e, "A reloaded trade is not watched.");
                false
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn mark_degraded_for_test(&self, trade_id: &str) {
        lock(&self.degraded).insert(trade_id.to_owned());
    }

    /// Whether a served trade lacks a part of its defence since the reload; `GetTradeStatus`
    /// reports it as `degraded`.
    pub(crate) fn is_degraded(&self, trade_id: &str) -> bool {
        lock(&self.degraded).contains(trade_id)
    }

    /// Whether the outbox may lack a stored entry of the trade: one that does not load, or any
    /// before the store is open.
    pub(crate) fn may_miss_queued_tx(&self, trade_id: &str) -> bool {
        if self.dir.is_some() && self.store().is_none() {
            return true;
        }
        let unloaded = lock(&self.unloaded_entries);
        unloaded.contains(&None) || unloaded.contains(&Some(trade_id.to_owned()))
    }

    /// `FAILED_PRECONDITION` for a stored trade that is not served, `None` for any other.
    pub(crate) fn unavailable(&self, trade_id: &str) -> Option<Status> {
        let kind = lock(&self.unavailable).get(trade_id).copied();
        kind.map(Unavailable::status).or_else(|| {
            let message = "the id of a stored trade cannot be read, and it may be this one";
            self.maybe_unnamed(trade_id).then(|| quarantined(message))
        })
    }

    pub(crate) fn unavailable_kind(&self, trade_id: &str) -> Option<Unavailable> {
        let kind = lock(&self.unavailable).get(trade_id).copied();
        let maybe_unnamed = || {
            self.maybe_unnamed(trade_id)
                .then_some(Unavailable::Unloadable)
        };
        kind.or_else(maybe_unnamed)
    }

    /// Whether a stored row with no readable trade id may be that of `trade_id`.
    fn maybe_unnamed(&self, trade_id: &str) -> bool {
        self.unnamed_row.load(Ordering::SeqCst) && !lock(&self.committed).contains_key(trade_id)
    }

    /// Writes the setup row of a new trade: its id, role and network, and no secret. It makes a
    /// restart answer the trade with `SETUP_ABORTED` rather than as unknown.
    pub(crate) fn add_setup(&self, model: &TradeModel) -> Result<(), Status> {
        let Some(store) = self.writable()? else {
            return Ok(());
        };
        if lock(&self.committed).contains_key(model.trade_id()) {
            return Err(already_exists());
        }
        // The store writes no second row for an id, so a concurrent init of the same id never
        // replaces the row of a trade that went on.
        store
            .commit(&row(model, 0, None, RowStatus::Setup, &[]), None)
            .map_err(|e| match e {
                StoreError::Stale => already_exists(),
                e => store_failure(e),
            })?;
        lock(&self.committed).insert(
            model.trade_id().to_owned(),
            Committed {
                state_seq: 0,
                record: None,
                setup_record: vec![],
            },
        );
        Ok(())
    }

    /// The store to write to: `None` in memory, `UNAVAILABLE` while it is not open.
    fn writable(&self) -> Result<Option<Arc<TradeStore>>, Status> {
        if self.dir.is_none() {
            return Ok(None);
        }
        self.store().map(Some).ok_or_else(store_locked)
    }

    /// Commits `model` past `Init` if its record changed since the last commit; in `Init`, the
    /// coins it locked to its setup row.
    pub(crate) fn commit(&self, model: &TradeModel) -> Result<(), Status> {
        if model.state() == TradeState::Init {
            return self.commit_setup(model);
        }
        let Some(store) = self.writable()? else {
            return Ok(());
        };
        let record = model.encode_record();
        // Not held across the write, which waits for the disk: the model's lock keeps the
        // commits of one trade in order, and the store refuses one from an old view.
        let expected = {
            let committed = lock(&self.committed);
            let last = committed.get(model.trade_id());
            if last
                .and_then(|c| c.record.as_ref())
                .is_some_and(|r| **r == *record)
            {
                return Ok(());
            }
            last.map(|c| c.state_seq)
        };
        let committed_seq = expected.unwrap_or(0);
        let state_seq = committed_seq + 1;
        let error_state = model.error_state().map(TradeErrorState::stored_name);
        match store.commit(
            &row(model, state_seq, error_state, RowStatus::Live, &record),
            expected,
        ) {
            Ok(()) => {}
            Err(StoreError::Stale) => match store.trade(model.trade_id()) {
                Ok(Some(stored)) if is_live_row(&stored, state_seq, &record) => {
                    // An earlier commit whose outcome was unknown wrote this very row, but its
                    // sync may have failed, and a power loss can then still take the row back. It
                    // is written again, so that the answer leaves only once a sync succeeded.
                    let rewritten = store.rewrite(&row(
                        model,
                        state_seq,
                        error_state,
                        RowStatus::Live,
                        &record,
                    ));
                    if let Err(e) = rewritten {
                        error!(
                            trade_id = model.trade_id(),
                            state_seq,
                            error = %e,
                            "A trade commit found its row on disk, but writing it again failed."
                        );
                        return Err(store_status(&e));
                    }
                    info!(
                        trade_id = model.trade_id(),
                        state_seq, "A trade commit was already on disk; it is written again."
                    );
                }
                row => {
                    let (found, advice) = doubt(&row, committed_seq);
                    error!(
                        trade_id = model.trade_id(),
                        state_seq,
                        found,
                        advice,
                        "The trade's stored row is not the one this daemon wrote: a commit that \
                         failed wrote it, another daemon uses this directory, or the store was \
                         restored from a copy or is damaged."
                    );
                    return Err(store_status(&StoreError::Stale));
                }
            },
            Err(e) => {
                error!(
                    trade_id = model.trade_id(),
                    state_seq,
                    error = %e,
                    "A trade's commit failed. It may be stored all the same."
                );
                return Err(store_status(&e));
            }
        }
        lock(&self.committed).insert(
            model.trade_id().to_owned(),
            Committed {
                state_seq,
                record: Some(record),
                setup_record: vec![],
            },
        );
        lock(&self.in_doubt).remove(model.trade_id());
        Ok(())
    }

    /// Lists the coins that a setup in `Init` locked, its own half deposit's inputs, in its
    /// setup row (D5), if they changed. A setup that locked none yet writes nothing. The coins
    /// are locked before this runs, inside the step's wallet borrow, so a crash in between
    /// leaves a lock that no row lists, which only the stray sweep releases, at the first use of
    /// the wallet after a load at which every row and outbox entry loaded.
    fn commit_setup(&self, model: &TradeModel) -> Result<(), Status> {
        let Some(store) = self.writable()? else {
            return Ok(());
        };
        let Ok(coins) = model.my_deposit_inputs() else {
            return Ok(());
        };
        let trade_id = model.trade_id();
        let record = setup_record(&coins);
        match lock(&self.committed).get(trade_id) {
            Some(c) if c.record.is_none() && c.setup_record != record => {}
            _ => return Ok(()),
        }
        match store.write_setup_record(trade_id, &record) {
            Ok(true) => {}
            Ok(false) => {
                error!(
                    trade_id,
                    "The setup's stored row is no longer a setup: another daemon uses this \
                     directory, or the store was restored from a copy. Restart the daemon."
                );
                return Err(store_status(&StoreError::Stale));
            }
            Err(e) => return Err(store_failure(e)),
        }
        if let Some(committed) = lock(&self.committed).get_mut(trade_id) {
            committed.setup_record = record;
        }
        Ok(())
    }

    /// Stores the abort of a setup (D5): its row becomes `aborted`, still listing its coins, and
    /// every later call on the trade is `SETUP_ABORTED`. Without a store the abort lives in
    /// memory. A row that is no longer a setup is left alone and the abort refused, unless it is
    /// already aborted: an earlier write whose call failed was applied after all.
    ///
    /// The trade is marked aborted before the write, so a step queued behind a write that fails
    /// is refused too: the write may have been applied, and then the store refuses every commit of
    /// the trade. The caller keeps the setup's model until this succeeds; a repeat writes again.
    pub(crate) fn abort_setup(&self, trade_id: &str) -> Result<(), Status> {
        let store = self.writable()?;
        lock(&self.unavailable).insert(trade_id.to_owned(), Unavailable::Aborted);
        if let Some(store) = store {
            match store.abort_setup(trade_id) {
                Ok(true) => {}
                // Its sync may have failed, and a power loss can then still take the abort back,
                // so it is written again before the coins go free.
                Ok(false) if store.rewrite_abort(trade_id).map_err(store_failure)? => {
                    info!(
                        trade_id,
                        "A setup abort was already on disk; it is written again."
                    );
                }
                Ok(false) => {
                    error!(
                        trade_id,
                        "The setup to abort has no setup row: another daemon uses this \
                         directory, or the store was restored from a copy."
                    );
                    return Err(store_status(&StoreError::Stale));
                }
                Err(e) => return Err(store_failure(e)),
            }
        }
        Ok(())
    }

    /// Releases the `coins` of the aborted setup `trade_id` in `wallet`, which the caller holds,
    /// by the release rule: a coin that a trade in `models` or a queued tx spends is not
    /// unlocked, nor is any while those cannot be read; the wallet's holds of the trade end too.
    /// Once nothing is pending the setup's row is emptied, and what is left is kept for
    /// [`Self::retry_releases`].
    pub(crate) fn release_setup_coins(
        &self,
        wallet: &mut dyn ProtocolWalletApi,
        models: &TradeModelMemoryStore,
        trade_id: &str,
        coins: Vec<OutPoint>,
    ) -> Result<Released, Status> {
        let store = self.writable()?;
        Ok(self.release_coins(store.as_deref(), wallet, models, trade_id, coins))
    }

    fn release_coins(
        &self,
        store: Option<&TradeStore>,
        wallet: &mut dyn ProtocolWalletApi,
        models: &TradeModelMemoryStore,
        trade_id: &str,
        coins: Vec<OutPoint>,
    ) -> Released {
        let mut done = Released::default();
        match wallet.release_utxos(trade_id) {
            Ok(held) => done.released.extend(held),
            Err(e) => warn!(trade_id, error = %e, "A hold of an aborted setup stays."),
        }
        match self.coins_of_trades(models) {
            None => done.pending = coins,
            Some(mut owned) => {
                // The wallet unlocks no held coin: what another trade holds is none of the setup's.
                let held = wallet.reserved_utxos().into_iter();
                let others = held.filter(|(_, owner)| owner != trade_id);
                owned.extend(others.map(|(coin, _)| coin));
                for coin in coins {
                    if owned.contains(&coin) || !wallet.is_utxo_locked(coin) {
                        continue;
                    }
                    match wallet.unlock_utxo(coin) {
                        Ok(()) => {
                            info!(trade_id, %coin, "Coin of an aborted trade setup released.");
                            done.released.push(coin);
                        }
                        Err(e) => {
                            warn!(trade_id, %coin, error = %e, "A coin of an aborted setup stays locked.");
                            done.pending.push(coin);
                        }
                    }
                }
            }
        }
        // A row that cannot be read stays as it is: the retry of a failed open may find the row of
        // a setup that the first try aborted damaged since.
        let refused = lock(&self.unavailable).get(trade_id) == Some(&Unavailable::Unloadable);
        let store = store.filter(|_| !refused);
        let cleared = done.pending.is_empty()
            && store.is_none_or(|store| match store.clear_aborted_record(trade_id) {
                Ok(_) => true,
                Err(e) => {
                    error!(trade_id, error = %e, "The row of a released setup is not emptied.");
                    false
                }
            });
        let mut releases = lock(&self.releases);
        if cleared {
            releases.remove(trade_id);
        } else {
            releases.insert(trade_id.to_owned(), done.pending.clone());
        }
        done
    }

    /// Takes up every release that is not complete, in `wallet`, which the caller holds.
    pub(crate) fn retry_releases(
        &self,
        wallet: &mut dyn ProtocolWalletApi,
        models: &TradeModelMemoryStore,
    ) {
        let pending: Vec<_> = lock(&self.releases)
            .iter()
            .map(|(id, coins)| (id.clone(), coins.clone()))
            .collect();
        if pending.is_empty() {
            return;
        }
        let Ok(store) = self.writable() else {
            return;
        };
        for (trade_id, coins) in pending {
            self.release_coins(store.as_deref(), wallet, models, &trade_id, coins);
        }
    }

    /// Whether the release of any aborted setup is not complete.
    pub(crate) fn has_pending_releases(&self) -> bool {
        !lock(&self.releases).is_empty()
    }

    /// Whether the release of the aborted setup `trade_id` is not complete.
    pub(crate) fn release_pending(&self, trade_id: &str) -> Option<Vec<OutPoint>> {
        lock(&self.releases).get(trade_id).cloned()
    }

    /// The coins of the aborted setup `trade_id` that the release rule holds back in this run,
    /// or that stay locked as its abort is not on disk yet.
    pub(crate) fn held_back(&self, trade_id: &str) -> Vec<OutPoint> {
        self.kept_coins().remove(trade_id).unwrap_or_default()
    }

    /// The coins that the trades in `models` and the queued txs spend: a deposit's inputs, or a
    /// setup's own half deposit's. `None` if one of them cannot be read.
    fn coins_of_trades(&self, models: &TradeModelMemoryStore) -> Option<BTreeSet<OutPoint>> {
        let queued = self.queued();
        let mut owned: BTreeSet<OutPoint> = queued
            .iter()
            .flat_map(|entry| entry.submission.txs())
            .flat_map(|tx| tx.input.iter().map(|input| input.previous_output))
            .collect();
        let models: Vec<_> = lock(models).values().map(Arc::clone).collect();
        for model in models {
            let Ok(model) = model.lock() else {
                error!("A trade's lock is poisoned: no coin of an aborted setup is released.");
                return None;
            };
            match model.deposit_inputs() {
                Ok(inputs) => owned.extend(inputs),
                Err(_) if model.state() == TradeState::Init => {
                    owned.extend(model.my_deposit_inputs().unwrap_or_default());
                }
                Err(e) => {
                    error!(trade_id = model.trade_id(), error = %e, "Deposit inputs unreadable: no coin of an aborted setup is released.");
                    return None;
                }
            }
        }
        Some(owned)
    }

    /// Puts `model` back to its last committed record, if it has one, but keeps a peer share for
    /// our payout that it holds, with the full key it gives: "no error and no reload discards it".
    /// The same goes for a Deposit Tx that was seen in a block and the tip of a release, which no
    /// record holds.
    fn reload_keeping_share(&self, model: &mut TradeModel) {
        let received = model.peer_private_key_share_for_my_output();
        let seen = model.deposit_seen();
        let release_tip = model.pending_release_tip();
        self.reload_model(model);
        model.keep_deposit_seen(seen);
        model.keep_pending_release_tip(release_tip);
        if let Some(share) = received {
            let kept = model
                .set_peer_private_key_share_for_my_output(share)
                .and_then(|()| model.aggregate_private_keys_for_my_output().map(drop));
            if let Err(e) = kept {
                error!(trade_id = model.trade_id(), error = %e, "A received key share does not fit the reloaded trade.");
            }
        }
    }

    /// Puts `model` back to its last committed record, if it has one.
    fn reload_model(&self, model: &mut TradeModel) {
        let committed = lock(&self.committed);
        let Some(record) = committed
            .get(model.trade_id())
            .and_then(|c| c.record.as_ref())
        else {
            return;
        };
        match TradeModel::decode_record(record) {
            Ok(stored) => *model = stored,
            Err(e) => {
                error!(trade_id = model.trade_id(), error = %e, "The committed record no longer loads.");
            }
        }
    }

    /// Ends a step on `model` by the commit rule of this module.
    pub(crate) fn finish<T>(
        &self,
        model: &mut TradeModel,
        outcome: Result<T, Status>,
    ) -> Result<T, Status> {
        let committed = match &outcome {
            Err(_) if self.dir.is_some() && self.is_stored(model.trade_id()) => {
                self.reload_keeping_share(model);
                self.commit(model)
            }
            _ => self.commit(model),
        };
        match committed {
            Ok(()) => outcome,
            Err(failure) => {
                // Only a commit of the record that holds the kept tip decides on it: a failed
                // commit of another change says nothing of the release's row.
                let tip = model.pending_release_tip();
                let wrote_nothing =
                    tip.is_some() && model.released_tip() == tip && !self.may_be_on_disk(model);
                self.reload_keeping_share(model);
                if wrote_nothing {
                    model.forget_pending_release_tip();
                }
                if let Err(e) = outcome {
                    warn!(trade_id = model.trade_id(), error = %e, "A failed step was not committed.");
                }
                Err(failure)
            }
        }
    }

    /// Whether the row that a failed commit of `model` would have written may be on disk: it is
    /// there, read through the connection that committed, or it cannot be read. A release tip is
    /// kept over the failure only then, as the retry must make that very record; over a commit
    /// that wrote nothing, the retry reads a new tip, so the peer's window for its message is not
    /// cut short by the time the commit stayed failed.
    fn may_be_on_disk(&self, model: &TradeModel) -> bool {
        let Some(store) = self.store() else {
            return false;
        };
        let state_seq = self.state_seq(model.trade_id()) + 1;
        match store.trade(model.trade_id()) {
            Ok(Some(row)) => is_live_row(&row, state_seq, &model.encode_record()),
            Ok(None) => false,
            Err(_) => true,
        }
    }

    /// Whether the trade has a committed record past `Init`; always true without a store. A model
    /// past `Init` whose first commit failed is not stored yet.
    pub(crate) fn is_stored(&self, trade_id: &str) -> bool {
        self.dir.is_none()
            || lock(&self.committed)
                .get(trade_id)
                .is_some_and(|c| c.record.is_some())
    }

    /// Whether the stored row of a trade, whose model the caller has locked, is the one that this
    /// daemon committed last; always true without a store. A commit that reported an error may
    /// have written its row all the same: until a commit of the same record finds the row (see
    /// [`Self::commit`]), a restart would load what this daemon does not know of. A row that
    /// cannot be read is not known to be the one.
    pub(crate) fn is_settled(&self, trade_id: &str) -> bool {
        if self.dir.is_none() {
            return true;
        }
        let committed = lock(&self.committed)
            .get(trade_id)
            .and_then(|last| Some((last.state_seq, last.record.clone()?)));
        let Some((store, (state_seq, record))) = self.store().zip(committed) else {
            return false;
        };
        match store.trade(trade_id) {
            Ok(Some(row)) if is_live_row(&row, state_seq, &record) => {
                lock(&self.in_doubt).remove(trade_id);
                true
            }
            row => {
                self.row_in_doubt(trade_id, state_seq, &row);
                false
            }
        }
    }

    /// Logs that the status of a trade found its stored row in doubt, and returns whether it was
    /// not yet logged since the row was last the known one: a client may read the status again and
    /// again.
    fn row_in_doubt(&self, trade_id: &str, committed_seq: u64, row: &ReadRow) -> bool {
        let new = lock(&self.in_doubt).insert(trade_id.to_owned());
        if new {
            let (found, advice) = doubt(row, committed_seq);
            error!(
                trade_id,
                state_seq = committed_seq,
                found,
                advice,
                "The trade's stored row is not the one this daemon committed last."
            );
        }
        new
    }

    /// The number of commits of a trade, `0` for one not committed past `Init`.
    pub(crate) fn state_seq(&self, trade_id: &str) -> u64 {
        lock(&self.committed)
            .get(trade_id)
            .map_or(0, |c| c.state_seq)
    }
}

/// The encoded `SetupRecord` that lists `coins`.
pub(crate) fn setup_record(coins: &[OutPoint]) -> Vec<u8> {
    pb::SetupRecord {
        reserved_coins: coins.iter().map(consensus::serialize).collect(),
    }
    .encode_to_vec()
}

/// The coins that the record of a setup or aborted row lists, `None` for a record that a setup
/// does not write: which coins it locked is then not known. A field that is not a `SetupRecord`'s
/// counts too, as a record of any other kind may decode as one that lists nothing.
fn setup_coins(record: &[u8]) -> Option<Vec<OutPoint>> {
    let coins: Vec<OutPoint> = pb::SetupRecord::decode(record)
        .ok()?
        .reserved_coins
        .iter()
        .map(|coin| consensus::deserialize(coin).ok())
        .collect::<Option<_>>()?;
    (setup_record(&coins) == record).then_some(coins)
}

fn row<'a>(
    model: &'a TradeModel,
    state_seq: u64,
    error_state: Option<&'a str>,
    status: RowStatus,
    record: &'a [u8],
) -> TradeRow<'a> {
    TradeRow {
        trade_id: model.trade_id(),
        role: model.role_name(),
        network: model.network().to_core_arg(),
        state: model.state().stored_name(),
        error_state,
        state_seq,
        status,
        record,
    }
}

/// The stored row of one trade as read.
type ReadRow = Result<Option<StoredTrade>, StoreError>;

const RESTART: &str = "If a repeat of the failed step does not settle the trade, copy the data \
                       directory, then restart the daemon, which loads this row. It loads no \
                       queued tx whose row cannot be read.";
const KEEP_RUNNING: &str = "Do not stop the daemon before its data directory is copied and \
                            checked: a restart may lose what only the daemon still knows of the \
                            trade, and does not load it from a row that cannot be read.";

/// What the log says of a row that is not the one which the daemon committed last, with the number
/// `committed_seq`: what was found, and what to do. A restart helps only if it loads a newer row.
fn doubt(row: &ReadRow, committed_seq: u64) -> (String, &'static str) {
    match row {
        Ok(Some(row)) => {
            let newer = row.status == RowStatus::Live && row.state_seq > committed_seq;
            (
                format!("{:?} row, number {}", row.status, row.state_seq),
                if newer { RESTART } else { KEEP_RUNNING },
            )
        }
        Ok(None) => ("no row".to_owned(), KEEP_RUNNING),
        Err(e) => (e.to_string(), KEEP_RUNNING),
    }
}

/// Whether `row` is the live row with `state_seq` and `record`.
fn is_live_row(row: &StoredTrade, state_seq: u64, record: &[u8]) -> bool {
    row.status == RowStatus::Live && row.state_seq == state_seq && **row.record == *record
}

#[expect(clippy::needless_pass_by_value, reason = "a `map_err` function")]
fn store_failure(error: StoreError) -> Status {
    error!(error = %error, "Trade store failure.");
    store_status(&error)
}

/// `STORE_FAILURE` (ADR-0009 D3), also for a commit that another writer made stale. The text
/// names no table, column or path.
fn store_status(error: &StoreError) -> Status {
    match error {
        StoreError::WrongKey => error::status(
            Reason::StoreFailure,
            "the trade store does not open with this wallet's seed words: it is another \
             wallet's, or it is damaged. Do not delete it, as it may hold the only copy of a \
             trade's keys",
        ),
        _ => error::status(Reason::StoreFailure, STORE_FAILURE),
    }
}

/// `STORE_LOCKED` (ADR-0004 D2): every `Musig` call until the wallet is open.
fn store_locked() -> Status {
    error::status(Reason::StoreLocked, STORE_LOCKED)
}

fn already_exists() -> Status {
    error::status(Reason::TradeAlreadyExists, "trade already exists")
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Locks again the wallet coins that the child of a queued package spends besides its parent, as
/// a stop between the enqueue and the lock, or a lock that failed, leaves such a coin selectable
/// by a later trade or send, which would keep the child from being mined. Locking a coin again
/// changes nothing.
fn lock_queued_child_coins(queued: &[OutboxEntry], wallet: &mut dyn ProtocolWalletApi) {
    let coins: BTreeSet<OutPoint> = queued
        .iter()
        .filter_map(|entry| match &entry.submission {
            Submission::Package { parent, child } => Some((parent.compute_txid(), child)),
            _ => None,
        })
        .flat_map(|(parent, child)| {
            child
                .input
                .iter()
                .map(|input| input.previous_output)
                .filter(move |coin| coin.txid != parent)
        })
        .collect();
    for coin in coins {
        if wallet.is_utxo_locked(coin) {
            continue;
        }
        match wallet.lock_utxo(coin) {
            Ok(()) => info!(%coin, "Coin of a queued CPFP child locked again."),
            Err(e) => warn!(%coin, error = %e, "A coin of a queued CPFP child is not locked."),
        }
    }
}

/// The served trades past their setup and not closed, if the wallet holds no trade key
/// ([`ProtocolWalletApi::holds_no_trade_key`]): each took a key of this wallet, so a wallet that
/// holds none lost their reservations, as a restore from seed words does.
fn trades_without_their_key(
    models: &TradeModelMemoryStore,
    wallet: &dyn ProtocolWalletApi,
) -> Vec<String> {
    if !wallet.holds_no_trade_key() {
        return vec![];
    }
    let models: Vec<_> = lock(models).values().map(Arc::clone).collect();
    models
        .iter()
        .filter_map(|model| {
            let model = model.lock().unwrap_or_else(PoisonError::into_inner);
            (model.state() != TradeState::Init && !model.is_closed())
                .then(|| model.trade_id().to_owned())
        })
        .collect()
}

/// Locks again our inputs of each served trade's Deposit Tx. A restore from seed words over a
/// kept store loses every lock, and the wallet, which sees no mempool, takes the inputs of a
/// Deposit Tx in no block for unspent: a payment or a new setup could select one and fail the
/// trade. A setup's inputs are left to its release. An input that the wallet does not hold as a
/// coin is spent already, by the Deposit Tx in a block or by a reclaim. A trade whose lock a
/// panic poisoned is read anyway: its deposit inputs are set once, and locking them is the safe
/// side, as the stray sweep then releases nothing. An input that is no coin of the wallet while
/// `engine` shows its Deposit Tx able to confirm still ([`deposit_may_still_confirm`]) is warned
/// of: an unsupported case, as an unconfirmed funding coin after a restore or an older wallet
/// file, leaves it free once a sync finds it.
fn lock_deposit_inputs(
    models: &TradeModelMemoryStore,
    wallet: &mut dyn ProtocolWalletApi,
    engine: Option<&ChainEngine>,
) {
    let models: Vec<_> = lock(models).values().map(Arc::clone).collect();
    let mut coins = BTreeMap::new();
    for model in &models {
        let model = model.lock().unwrap_or_else(|poisoned| {
            error!(
                trade_id = poisoned.get_ref().trade_id(),
                "A trade's lock is poisoned: its deposit inputs are locked again all the same."
            );
            poisoned.into_inner()
        });
        if model.state() == TradeState::Init {
            continue;
        }
        match model.my_deposit_inputs() {
            Ok(inputs) => {
                coins.extend(
                    inputs
                        .into_iter()
                        .map(|coin| (coin, model.trade_id().to_owned())),
                );
            }
            Err(e) => {
                warn!(trade_id = model.trade_id(), error = %e, "The deposit inputs of a trade are unreadable: none is locked again.");
            }
        }
    }
    for (coin, trade_id) in coins {
        if wallet.is_utxo_locked(coin) {
            continue;
        }
        match wallet.lock_utxo(coin) {
            Ok(()) => info!(%coin, "Deposit input of a trade locked again."),
            Err(WalletErrorKind::InvalidUTXO) if deposit_may_still_confirm(engine, &trade_id) => {
                warn!(
                    trade_id,
                    %coin,
                    "A deposit input of a trade is no coin of the wallet while its Deposit Tx is in \
                     no block, so it is not locked again: a payment may select it once a sync finds \
                     it, and replace the Deposit Tx."
                );
            }
            Err(WalletErrorKind::InvalidUTXO) => {
                debug!(%coin, "A deposit input of a trade is no coin of the wallet: spent already.");
            }
            Err(e) => warn!(%coin, error = %e, "A deposit input of a trade is not locked."),
        }
    }
}

/// Whether `engine` watches the trade and its latest status shows the Deposit Tx in no block
/// and no other tx in a block spending one of its inputs, as a reclaim does; `false` before the
/// trade's first status.
fn deposit_may_still_confirm(engine: Option<&ChainEngine>, trade_id: &str) -> bool {
    engine.is_some_and(|engine| {
        engine.is_tracking(trade_id)
            && engine
                .subscribe(trade_id)
                .borrow()
                .as_ref()
                .is_some_and(|status| {
                    status.deposit.block_height.is_none()
                        && status.spend(SpendClass::DepositConflicted).is_none()
                })
    })
}

/// Takes again each hold of a live trade's Redirect reserve (ADR-0003 D4 (e)) that the wallet
/// lost. It only locks, so it waits for no other row or entry. A hold the wallet refuses leaves
/// the coin locked at least, as the Redirect child spends its reserve by outpoint whether it is
/// held or not; with no hold for the trade's release to end, the stray sweep of a later start
/// ends that lock. A trade whose lock a panic poisoned is read anyway, as its reserve is set
/// once.
fn restore_reserve_holds(models: &TradeModelMemoryStore, wallet: &mut dyn ProtocolWalletApi) {
    let models: Vec<_> = lock(models).values().map(Arc::clone).collect();
    let mut holds = vec![];
    for model in &models {
        let model = model.lock().unwrap_or_else(|poisoned| {
            error!(
                trade_id = poisoned.get_ref().trade_id(),
                "A trade's lock is poisoned: its Redirect reserve is held again all the same."
            );
            poisoned.into_inner()
        });
        if !model.redirect_reserve_held() {
            continue;
        }
        match model.redirect_reserve() {
            Ok(Some(reserve)) => holds.push((model.trade_id().to_owned(), reserve.outpoint)),
            Ok(None) => {}
            Err(e) => {
                error!(trade_id = model.trade_id(), error = %e, "The Redirect reserve is unreadable.");
            }
        }
    }
    for (trade_id, coin) in holds {
        let Err(e) = wallet.reserve_utxos(&trade_id, &[coin]) else {
            continue;
        };
        match wallet.lock_utxo(coin) {
            Ok(()) => {
                warn!(trade_id, %coin, error = %e, "The Redirect reserve of a trade is not held: locked only.");
            }
            Err(lock_error) => warn!(
                trade_id,
                %coin,
                error = %e,
                lock_error = %lock_error,
                "The Redirect reserve of a trade is neither held nor locked."
            ),
        }
    }
}

/// Releases every wallet coin lock that neither a reloaded trade's deposit nor a queued outbox
/// entry spends. A trade's half deposit locks coins (`psbt::reserve_inputs`), and so does the
/// CPFP child of a Warning Tx, which stays queued until it is final; a lock without either is
/// left by a setup that a restart aborted (INV-0004-04), or by a child that left the outbox. The
/// wallet's hold of a Redirect reserve (ADR-0003 D4 (e)) ends here too if its trade is gone or
/// released, unless a queued tx spends the reserve or it cannot be read, and a held coin keeps
/// its lock. The hold of a released trade is logged as the chain driver logs it, as the first
/// sync after a restart may store the release before this sweep runs in its wallet work. A lock
/// of any other kind must not be added without changing this sweep. The coins in `kept`, of
/// setups that no call releases yet, and their holds stay.
/// It fails closed: if the inputs of one trade cannot be read, the Redirect reserve of a holding
/// trade can be read neither from its record nor from the wallet's hold, or an outbox entry did
/// not load, its coins cannot be told from stray ones, so nothing is released. A trade whose
/// reserve record cannot be read counts as holding, also one whose hold ended with its release,
/// so such a trade stops the sweep at every start until its record is repaired or its row
/// removed, and the coins of aborted setups stay locked until then.
fn release_stray_coin_locks(
    models: &TradeModelMemoryStore,
    queued: &[OutboxEntry],
    kept: &BTreeMap<String, Vec<OutPoint>>,
    wallet: &mut dyn ProtocolWalletApi,
) {
    let models: Vec<_> = lock(models).values().map(Arc::clone).collect();
    let spent_by_queue: BTreeSet<OutPoint> = queued
        .iter()
        .flat_map(|entry| entry.submission.txs())
        .flat_map(|tx| tx.input.iter().map(|input| input.previous_output))
        .collect();
    // The trades whose Redirect reserve is held (ADR-0003 D4 (e)), also after a release while a
    // queued tx spends it, as the chain driver keeps such a hold.
    let mut holders = BTreeSet::new();
    let mut released = BTreeSet::new();
    // Holders whose reserve cannot be read: the coin of such a hold is known only by the hold.
    let mut unreadable = BTreeSet::new();
    let mut owned = spent_by_queue.clone();
    // The coins of setups that no call releases yet, and any hold of theirs, stay.
    holders.extend(kept.keys().cloned());
    owned.extend(kept.values().flatten());
    for model in &models {
        let inputs = match model.lock() {
            Ok(model) => {
                let reserve = model.redirect_reserve();
                let holds = match &reserve {
                    Ok(reserve) => {
                        model.redirect_reserve_held()
                            || reserve
                                .as_ref()
                                .is_some_and(|r| spent_by_queue.contains(&r.outpoint))
                    }
                    Err(_) => true,
                };
                if holds {
                    // Kept by its outpoint too, not only by the wallet's hold, which a restart
                    // may have lost and failed to take again.
                    match &reserve {
                        Ok(Some(reserve)) => {
                            owned.insert(reserve.outpoint);
                        }
                        Ok(None) => {}
                        Err(_) => {
                            unreadable.insert(model.trade_id().to_owned());
                        }
                    }
                    holders.insert(model.trade_id().to_owned());
                } else if model.redirect_reserve_released() {
                    released.insert(model.trade_id().to_owned());
                }
                model
                    .deposit_inputs()
                    .map_err(|e| format!("trade {}: {e}", model.trade_id()))
            }
            Err(_) => Err("a trade's lock is poisoned".to_owned()),
        };
        match inputs {
            Ok(inputs) => owned.extend(inputs),
            Err(reason) => {
                error!(
                    reason,
                    "Deposit inputs unreadable: no stray coin lock is released."
                );
                return;
            }
        }
    }
    let owners: BTreeSet<String> = wallet
        .reserved_utxos()
        .into_iter()
        .map(|(_, owner)| owner)
        .collect();
    if let Some(trade_id) = unreadable.difference(&owners).next() {
        error!(
            trade_id,
            "A trade's Redirect reserve record is unreadable and the wallet holds nothing for it: no stray coin lock is released until the record is repaired or the trade's row removed."
        );
        return;
    }
    // A hold whose trade is gone (a setup the restart aborted) or released ends.
    for owner in owners.difference(&holders) {
        match wallet.release_utxos(owner) {
            Ok(coins) => {
                for coin in coins {
                    if released.contains(owner) {
                        info!(trade_id = owner, %coin, "{RESERVE_RELEASED_LOG}");
                    } else {
                        info!(trade_id = owner, %coin, "Redirect reserve of an ended trade released.");
                    }
                }
            }
            Err(e) => warn!(trade_id = owner, error = %e, "A Redirect reserve stays held."),
        }
    }
    owned.extend(wallet.reserved_utxos().into_iter().map(|(coin, _)| coin));
    for utxo in wallet.list_locked_utxos() {
        if owned.contains(&utxo) {
            continue;
        }
        match wallet.unlock_utxo(utxo) {
            Ok(()) => info!(%utxo, "Coin of an aborted trade setup released."),
            Err(e) => warn!(%utxo, error = %e, "A stray coin lock could not be released."),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;
    use std::time::Duration;

    use bdk_wallet::bitcoin::hex::DisplayHex as _;
    use bdk_wallet::bitcoin::{Amount, Network, Transaction, Txid};
    use futures_util::StreamExt as _;
    use futures_util::stream::BoxStream;
    use protocol::state::ClosureType;
    use tonic::Code;
    use wallet::protocol_wallet_api::ProtocolWalletApi;

    use super::*;
    use crate::chain_engine::ChainEngine;
    use crate::protocol::Role;
    use crate::protocol::trade_tests::{TestWallet, Trade};
    use crate::trade_wallet::TradeWalletGuard;
    use crate::wallet::TxConfidence;

    type Result<T, E = anyhow::Error> = std::result::Result<T, E>;

    /// A trade wallet that gives the trade store key once `open` is set.
    pub(crate) struct StoreWallet {
        wallet: tokio::sync::Mutex<TestWallet>,
        pub(crate) open: AtomicBool,
        pub(crate) tip_height: Option<u32>,
        pub(crate) network: Network,
        /// The calls of [`TradeWallet::lock`] so far, each counted once it has the lock or is in
        /// the queue for it, so a call made after the count is seen comes after it. A task that
        /// has used up its budget with the runtime is counted before it is in the queue: a test
        /// that counts must not do so much in one poll.
        pub(crate) lock_calls: AtomicUsize,
    }

    impl StoreWallet {
        pub(crate) fn new(wallet: TestWallet) -> Self {
            Self {
                wallet: tokio::sync::Mutex::new(wallet),
                open: true.into(),
                tip_height: Some(100),
                network: Network::Regtest,
                lock_calls: 0.into(),
            }
        }

        /// The test wallet itself, for its fault switches; waits for the wallet lock.
        pub(crate) async fn test_wallet(&self) -> tokio::sync::MutexGuard<'_, TestWallet> {
            self.wallet.lock().await
        }
    }

    #[tonic::async_trait]
    impl TradeWallet for StoreWallet {
        async fn lock(&self) -> anyhow::Result<TradeWalletGuard<'_>> {
            let mut waiting = std::pin::pin!(self.wallet.lock());
            let first = std::future::poll_fn(|cx| {
                std::task::Poll::Ready(std::future::Future::poll(waiting.as_mut(), cx))
            })
            .await;
            self.lock_calls.fetch_add(1, Ordering::SeqCst);
            let locked = match first {
                std::task::Poll::Ready(locked) => locked,
                std::task::Poll::Pending => waiting.await,
            };
            Ok(tokio::sync::MutexGuard::map(locked, |wallet| {
                wallet as &mut (dyn ProtocolWalletApi + Send)
            }))
        }

        fn network(&self) -> Network {
            self.network
        }

        fn tip_height(&self) -> Option<u32> {
            self.tip_height
        }

        async fn publish(&self, tx: &Transaction) -> anyhow::Result<Txid> {
            Ok(tx.compute_txid())
        }

        fn tx_confidence_stream(&self, _: Txid) -> BoxStream<'static, Option<TxConfidence>> {
            futures_util::stream::empty().boxed()
        }

        async fn trade_store_key(&self) -> anyhow::Result<Zeroizing<[u8; 32]>> {
            if !self.open.load(Ordering::SeqCst) {
                return Err(WalletNotOpen.into());
            }
            Ok(Zeroizing::new([7; 32]))
        }
    }

    /// One daemon run over the store in `dir`, with an engine on `chain`.
    struct Run {
        durable: DurableTrades,
        models: TradeModelMemoryStore,
        engine: Arc<ChainEngine>,
    }

    impl Run {
        fn new(dir: &Path, chain: &Arc<chain::mock::MockChain>) -> Self {
            let outbox = Arc::new(StoreOutbox::default());
            let engine = Arc::new(ChainEngine::new(
                Arc::clone(chain) as _,
                Arc::clone(chain) as _,
                Arc::clone(&outbox) as _,
                chain.tip().height,
            ));
            let durable = DurableTrades::in_dir(dir.to_path_buf(), outbox);
            durable.set_engine(Arc::clone(&engine));
            Self {
                durable,
                models: TradeModelMemoryStore::default(),
                engine,
            }
        }
    }

    struct NoKeys;

    impl crate::chain_engine::TradeOracle for NoKeys {
        fn holds_seller_payout_key(&self, _: &str) -> bool {
            false
        }

        fn reveals_sellers_share(&self, _: &str, _: &Transaction) -> bool {
            false
        }
    }

    /// The error model's reason of a failed `result`, `None` if it succeeded or has no detail.
    fn reason<T>(result: &Result<T, Status>) -> Option<Reason> {
        result
            .as_ref()
            .err()
            .and_then(error::detail)
            .map(|detail| detail.reason())
    }

    fn stored_record(run: &Run, trade_id: &str) -> Option<Zeroizing<Vec<u8>>> {
        let model = run.models.get_trade_model(trade_id)?;
        let model = model.lock().ok()?;
        Some(model.encode_record())
    }

    #[tokio::test]
    async fn the_store_is_locked_until_the_wallet_is_open() -> Result<()> {
        // INV-0004-19: no trade call is served, and nothing is written, before the store opens.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let trade = Trade::set_up(true)?;
        let wallet = StoreWallet::new(TestWallet::funded(0));
        wallet.open.store(false, Ordering::SeqCst);
        let run = Run::new(dir.path(), &chain);

        let locked = run.durable.open(&run.models, &wallet).await;
        assert_eq!(reason(&locked), Some(Reason::StoreLocked));
        let commit = run.durable.commit(&trade.seller.model);
        assert_eq!(reason(&commit), Some(Reason::StoreLocked));
        let setup = TradeModel::new("t".to_owned(), Role::SellerAsMaker, Network::Regtest);
        let setup = run.durable.add_setup(&setup);
        assert_eq!(reason(&setup), Some(Reason::StoreLocked));
        assert!(!dir.path().join(crate::trade_store::STORE_FILE).exists());

        wallet.open.store(true, Ordering::SeqCst);
        run.durable.open(&run.models, &wallet).await?;
        run.durable.commit(&trade.seller.model)?;
        assert_eq!(run.durable.state_seq(trade.seller.model.trade_id()), 1);
        Ok(())
    }

    #[tokio::test]
    async fn a_reloaded_trade_that_signed_a_custom_payout_registers_its_txid() -> Result<()> {
        // ADR-0006 D5, INV-0006-10: after a restart the engine knows the payout by the txid of
        // our signed PSBT, also for a trade that signed but never finalized it.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let mut trade = Trade::set_up(true)?;
        let seller = &mut trade.seller;
        let (amount, rate) = (
            Amount::from_sat(100_000),
            bdk_wallet::bitcoin::FeeRate::from_sat_per_kwu(1_000),
        );
        seller
            .model
            .sign_custom_payout(amount, rate, &mut seller.wallet)?;
        assert!(
            seller.model.signed_custom_payout_tx().is_err(),
            "not finalized"
        );
        let txid = seller
            .model
            .custom_payout()
            .map(|(tx, ..)| tx.compute_txid());
        assert!(txid.is_some());
        let trade_id = seller.model.trade_id().to_owned();
        let wallet = StoreWallet::new(TestWallet::funded(0));
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        run.durable.commit(&seller.model)?;
        drop(run);

        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        assert!(run.engine.is_tracking(&trade_id));
        assert_eq!(run.engine.custom_payout_of(&trade_id), txid);
        Ok(())
    }

    #[tokio::test]
    async fn no_store_is_made_where_trades_are_refused() -> Result<()> {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir()?;
        #[cfg(unix)]
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let mut wallet = StoreWallet::new(TestWallet::funded(0));
        wallet.network = Network::Bitcoin;
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        assert!(!dir.path().join(crate::trade_store::STORE_FILE).exists());
        #[cfg(unix)]
        assert_eq!(
            std::fs::metadata(dir.path())?.permissions().mode() & 0o777,
            0o755,
            "the directory keeps its mode"
        );
        Ok(())
    }

    #[test]
    fn a_store_failure_is_logged_at_error_once_per_reason() {
        let durable = DurableTrades::default();
        assert!(durable.open_failed("one"));
        assert!(!durable.open_failed("one"));
        assert!(durable.open_failed("two"));
        assert!(durable.open_failed("one"));
    }

    #[tokio::test]
    async fn a_row_in_doubt_is_logged_once_until_it_is_settled() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let mut seller = Trade::set_up(true)?.seller.model;
        let id = seller.trade_id().to_owned();
        let run = Run::new(dir.path(), &chain);
        run.durable
            .open(&run.models, &StoreWallet::new(TestWallet::funded(0)))
            .await?;
        run.durable.commit(&seller)?;
        let set_row = |to: &str| {
            let store = run.durable.store().expect("open");
            store.execute_for_test(&format!("UPDATE trades SET {to}"))
        };
        for doubt in ["state_seq = 2", "status = 'unreadable'"] {
            set_row(doubt)?;
            assert!(!run.durable.is_settled(&id), "{doubt}");
            let again = run.durable.row_in_doubt(&id, 1, &Ok(None));
            assert!(!again, "{doubt}");
            set_row("state_seq = 1, status = 'live'")?;
            assert!(run.durable.is_settled(&id), "{doubt}");
            assert!(run.durable.row_in_doubt(&id, 1, &Ok(None)), "{doubt}: anew");
            assert!(run.durable.is_settled(&id), "{doubt}");
        }
        // Also by a commit, with no read of the status in between.
        set_row("record = x'00'")?;
        assert!(!run.durable.is_settled(&id));
        seller.set_start_height(seller.start_height() + 1);
        run.durable.commit(&seller)?;
        assert!(run.durable.row_in_doubt(&id, 2, &Ok(None)), "anew");
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_log_advises_a_restart_for_the_row_that_a_failed_commit_wrote() -> Result<()> {
        use crate::protocol::trade_tests::CapturedLog;
        use crate::trade_store::FailingDirSync;

        // The log is that of the whole process, and test trades share their ids: no other test
        // commits a trade this often.
        const COMMITS: u64 = 20;
        let log = CapturedLog::global();
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let mut seller = Trade::set_up(true)?.seller.model;
        let id = seller.trade_id().to_owned();
        let run = Run::new(dir.path(), &chain);
        run.durable
            .open(&run.models, &StoreWallet::new(TestWallet::funded(0)))
            .await?;
        for height in 1..=COMMITS {
            seller.set_start_height(u32::try_from(height)?);
            run.durable.commit(&seller)?;
        }
        assert_eq!(run.durable.state_seq(&id), COMMITS);
        // The fields of an event are logged together, the message first.
        let assert_logged = |message_end: &str, state_seq: u64, found: &str, advice: &str| {
            let event = format!(
                "{message_end}\ntrade_id={id:?}\nstate_seq={state_seq}\nfound={found:?}\n\
                 advice={advice:?}\n"
            );
            assert!(log.contents().contains(&event), "{event}");
        };
        let (status, refusal) = ("committed last.", "or is damaged.");

        let fault = FailingDirSync::new(dir.path())?;
        seller.set_start_height(100);
        let failed = run.durable.commit(&seller);
        assert_eq!(reason(&failed), Some(Reason::StoreFailure));
        drop(fault);
        let stored = format!("Live row, number {}", COMMITS + 1);
        assert!(!run.durable.is_settled(&id));
        assert_logged(status, COMMITS, &stored, RESTART);
        // A commit of another record does not find the row to be its own.
        seller.set_start_height(101);
        let refused = run.durable.commit(&seller);
        assert_eq!(reason(&refused), Some(Reason::StoreFailure));
        assert_logged(refusal, COMMITS + 1, &stored, RESTART);

        // The repeat of the failed commit takes the row. A row that is as old as the known one is
        // not what a failed commit leaves.
        seller.set_start_height(100);
        run.durable.commit(&seller)?;
        assert_eq!(run.durable.state_seq(&id), COMMITS + 1);
        let store = run.durable.store().expect("open");
        store.execute_for_test("UPDATE trades SET record = x'00'")?;
        assert!(!run.durable.is_settled(&id));
        assert_logged(status, COMMITS + 1, &stored, KEEP_RUNNING);
        Ok(())
    }

    /// A commit whose directory sync failed may have left its row on disk, where a power loss can
    /// still take it back. The repeat that finds the row writes it again, so it answers OK only
    /// once a sync succeeded.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_repeated_commit_that_finds_its_row_answers_only_after_a_sync() -> Result<()> {
        use crate::trade_store::FailingDirSync;

        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let mut seller = Trade::set_up(true)?.seller.model;
        let id = seller.trade_id().to_owned();
        let run = Run::new(dir.path(), &chain);
        run.durable
            .open(&run.models, &StoreWallet::new(TestWallet::funded(0)))
            .await?;
        run.durable.commit(&seller)?;

        let fault = FailingDirSync::new(dir.path())?;
        seller.set_start_height(100);
        let failed = run.durable.commit(&seller);
        assert_eq!(reason(&failed), Some(Reason::StoreFailure));
        // The case under test: the failed commit wrote its row, which the repeat then finds.
        let stored = run
            .durable
            .store()
            .expect("open")
            .trade(&id)?
            .expect("the row");
        assert_eq!((stored.status, stored.state_seq), (RowStatus::Live, 2));
        assert_eq!(*stored.record, *seller.encode_record());
        let repeated = run.durable.commit(&seller);
        assert_eq!(reason(&repeated), Some(Reason::StoreFailure));
        assert!(!run.durable.is_settled(&id));
        drop(fault);
        run.durable.commit(&seller)?;
        assert_eq!(run.durable.state_seq(&id), 2);
        assert!(run.durable.is_settled(&id));
        Ok(())
    }

    #[tokio::test]
    async fn a_row_in_doubt_takes_no_page_from_the_running_daemon() -> Result<()> {
        // The pages that the daemon has in memory may be the last good copy of one that is damaged
        // in the file: with it the answer of any trade is queued and a trade is committed, until
        // something drops it.
        let chain = Arc::new(chain::mock::MockChain::new());
        let trade = Trade::set_up(true)?;
        let (mut seller, mut buyer) = (trade.seller.model, trade.buyer.model);
        let id = buyer.trade_id().to_owned();
        let deposit = buyer.signed_deposit_tx_with(seller.deposit_psbt()?.clone())?;
        let entry = |lock_time| OutboxEntry {
            trade_id: id.clone(),
            submission: Submission::Single(Transaction {
                lock_time: bdk_wallet::bitcoin::absolute::LockTime::from_consensus(lock_time),
                ..deposit.clone()
            }),
            parent_fee_rate: None,
            package_fee: None,
        };
        let height = seller.start_height();
        let (mut page, mut pages, mut failed) = (1, 2, vec![]);
        while page < pages {
            let dir = tempfile::tempdir()?;
            let run = Run::new(dir.path(), &chain);
            let wallet = StoreWallet::new(TestWallet::funded(0));
            run.durable.open(&run.models, &wallet).await?;
            run.durable.commit(&buyer)?;
            run.durable.commit(&seller)?;
            run.engine.enqueue(&entry(1))?;
            let store = run.durable.store().expect("open");
            let record = seller.encode_record();
            store.commit(&row(&seller, 2, None, RowStatus::Live, &record), Some(1))?;

            let path = dir.path().join(crate::trade_store::STORE_FILE);
            let mut file = std::fs::read(&path)?;
            let page_size = 4096;
            pages = file.len() / page_size;
            file[page * page_size + page_size / 2] ^= 1;
            // In place, so that the open connection reads it.
            let mut open = std::fs::OpenOptions::new().write(true).open(&path)?;
            std::io::Write::write_all(&mut open, &file)?;

            assert!(!run.durable.is_settled(seller.trade_id()), "page {page}");
            seller.set_start_height(height + 1);
            let refused = run.durable.commit(&seller);
            assert_eq!(reason(&refused), Some(Reason::StoreFailure), "page {page}");
            let queued = run.engine.enqueue(&entry(2)).is_ok();
            buyer.set_start_height(height + 1);
            let committed = run.durable.commit(&buyer).is_ok();
            seller.set_start_height(height);
            buyer.set_start_height(height);
            if !(queued && committed) {
                failed.push((page, queued, committed));
            }
            page += 1;
        }
        assert!(pages > 6, "{pages} pages");
        assert!(failed.is_empty(), "page, queued, committed: {failed:?}");
        Ok(())
    }

    #[test]
    fn the_log_advises_a_restart_for_a_newer_live_row_only() {
        let row = |status, state_seq| {
            let (trade_id, record) = ("id".to_owned(), vec![].into());
            Ok(Some(StoredTrade {
                trade_id,
                status,
                state_seq,
                record,
            }))
        };
        let cases = [
            (row(RowStatus::Live, 3), "Live row, number 3", RESTART),
            (row(RowStatus::Live, 2), "Live row, number 2", KEEP_RUNNING),
            (row(RowStatus::Live, 1), "Live row, number 1", KEEP_RUNNING),
            (
                row(RowStatus::Setup, 3),
                "Setup row, number 3",
                KEEP_RUNNING,
            ),
            (
                row(RowStatus::Aborted, 3),
                "Aborted row, number 3",
                KEEP_RUNNING,
            ),
            (Ok(None), "no row", KEEP_RUNNING),
            (
                Err(StoreError::MalformedRow("status")),
                "trade store row status is malformed",
                KEEP_RUNNING,
            ),
        ];
        for (row, found, advice) in cases {
            assert_eq!(doubt(&row, 2), (found.to_owned(), advice));
        }
    }

    #[tokio::test]
    async fn an_open_that_failed_late_is_retried_and_loads_each_trade_once() -> Result<()> {
        // The outbox table is gone, so the open fails after the reload has loaded and watched
        // the trades. Once it is back, a retry serves them as loaded, with the outbox entry.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let trade = Trade::set_up(true)?;
        let seller_id = trade.seller.model.trade_id().to_owned();
        let wallet = StoreWallet::new(TestWallet::funded(0));
        let deposit = trade
            .buyer
            .model
            .signed_deposit_tx_with(trade.seller.model.deposit_psbt()?.clone())?;
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        run.durable.commit(&trade.seller.model)?;
        run.engine.enqueue(&OutboxEntry {
            trade_id: seller_id.clone(),
            submission: Submission::Single(deposit.clone()),
            parent_fee_rate: None,
            package_fee: None,
        })?;
        let store = run.durable.store().expect("open");
        drop(run);
        store.execute_for_test("ALTER TABLE outbox RENAME TO outbox_moved")?;

        let run = Run::new(dir.path(), &chain);
        for _ in 0..2 {
            let failed = run.durable.open(&run.models, &wallet).await;
            assert_eq!(reason(&failed), Some(Reason::StoreFailure));
            assert!(run.durable.store().is_none());
            assert!(lock(&run.durable.open_failure).is_some());
        }
        assert!(
            run.engine.is_tracking(&seller_id),
            "loaded by the failed open"
        );
        store.execute_for_test("ALTER TABLE outbox_moved RENAME TO outbox")?;
        drop(store);

        run.durable.open(&run.models, &wallet).await?;
        assert!(lock(&run.durable.open_failure).is_none());
        assert_eq!(lock(&run.models).len(), 1);
        assert_eq!(run.durable.state_seq(&seller_id), 1);
        assert_eq!(
            stored_record(&run, &seller_id),
            Some(trade.seller.model.encode_record())
        );
        assert!(run.engine.is_queued(deposit.compute_txid()));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_store_works_on_the_runtime_musigd_runs() -> Result<()> {
        // There the store's disk work runs in `block_in_place`, nested in the reload.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let trade = Trade::set_up(true)?;
        let wallet = StoreWallet::new(TestWallet::funded(0));
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        run.durable.add_setup(&trade.buyer.model)?;
        run.durable.commit(&trade.seller.model)?;
        drop(run);
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        assert_eq!(run.durable.state_seq(trade.seller.model.trade_id()), 1);
        assert_eq!(
            run.durable.unavailable_kind(trade.buyer.model.trade_id()),
            Some(Unavailable::Aborted)
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_restart_serves_a_live_trade_again_and_aborts_a_setup() -> Result<()> {
        // The signed trade comes back as committed and is watched again, after every
        // restart, and keeps its coin locks.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let mut trade = Trade::set_up(true)?;
        let seller_id = trade.seller.model.trade_id().to_owned();
        // The trades were set up outside the store, so the first run opens it with another
        // wallet: its sweep would release their coins.
        let first_run_wallet = StoreWallet::new(TestWallet::funded(9));
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &first_run_wallet).await?;
        run.durable.commit(&trade.seller.model)?;
        run.durable.commit(&trade.seller.model)?;
        assert_eq!(
            run.durable.state_seq(&seller_id),
            1,
            "an unchanged trade is not committed"
        );
        trade.release_swap_partial_signature()?;
        run.durable.commit(&trade.seller.model)?;
        assert_eq!(run.durable.state_seq(&seller_id), 2);
        drop(run);

        let wallet = StoreWallet::new(std::mem::replace(
            &mut trade.seller.wallet,
            TestWallet::funded(9),
        ));
        let locked = wallet.lock().await?.list_locked_utxos();
        assert_ne!(
            locked,
            Vec::<OutPoint>::new(),
            "the seller's deposit coin is locked"
        );
        let chain = Arc::new(chain::mock::MockChain::new());
        for restart in 0..2 {
            let run = Run::new(dir.path(), &chain);
            run.durable.open(&run.models, &wallet).await?;
            assert_eq!(
                stored_record(&run, &seller_id),
                Some(trade.seller.model.encode_record()),
                "restart {restart}"
            );
            assert_eq!(run.durable.state_seq(&seller_id), 2);
            assert!(run.engine.is_tracking(&seller_id), "watched again");
            assert_eq!(wallet.lock().await?.list_locked_utxos(), locked);
        }

        // INV-0004-04: a setup is refused for good after a restart, and its coins are released.
        let dir = tempfile::tempdir()?;
        let wallet = StoreWallet::new(std::mem::replace(
            &mut trade.buyer.wallet,
            TestWallet::funded(9),
        ));
        let buyer_id = trade.buyer.model.trade_id().to_owned();
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &first_run_wallet).await?;
        run.durable.add_setup(&trade.buyer.model)?;
        drop(run);
        let locked = wallet.lock().await?.list_locked_utxos();
        assert_ne!(
            locked,
            Vec::<OutPoint>::new(),
            "the buyer's deposit coin is locked"
        );
        for restart in 0..2 {
            let run = Run::new(dir.path(), &chain);
            run.durable.open(&run.models, &wallet).await?;
            let refused = run.durable.unavailable(&buyer_id);
            assert_eq!(
                refused.and_then(|s| error::detail(&s)).map(|d| d.reason()),
                Some(Reason::SetupAborted),
                "restart {restart}"
            );
            assert!(run.models.get_trade_model(&buyer_id).is_none());
            assert_eq!(wallet.lock().await?.list_locked_utxos(), vec![]);
        }
        Ok(())
    }

    /// A store in `dir` that holds the buyer's setup row of a set-up trade, and the buyer's
    /// wallet, whose deposit coin is locked, as a setup that a restart aborts leaves it.
    async fn store_with_a_setup(dir: &Path) -> Result<(StoreWallet, String, Vec<OutPoint>)> {
        let chain = Arc::new(chain::mock::MockChain::new());
        let mut trade = Trade::set_up(true)?;
        let wallet = StoreWallet::new(std::mem::replace(
            &mut trade.buyer.wallet,
            TestWallet::funded(9),
        ));
        let run = Run::new(dir, &chain);
        run.durable
            .open(&run.models, &StoreWallet::new(TestWallet::funded(9)))
            .await?;
        run.durable.add_setup(&trade.buyer.model)?;
        let locked = wallet.lock().await?.list_locked_utxos();
        assert_ne!(locked, Vec::<OutPoint>::new(), "the deposit coin is locked");
        Ok((wallet, trade.buyer.model.trade_id().to_owned(), locked))
    }

    #[tokio::test]
    async fn an_unloadable_record_keeps_every_coin_lock() -> Result<()> {
        // A live record that does not load may own locked coins that the sweep cannot see, so
        // none is released; the other trades load as before.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let (wallet, setup_id, locked) = Box::pin(store_with_a_setup(dir.path())).await?;
        let store = TradeStore::open(dir.path(), &[7; 32])?;
        store.commit(
            &TradeRow {
                trade_id: "damaged",
                role: "SellerAsMaker",
                network: "regtest",
                state: "Deposit",
                error_state: None,
                state_seq: 1,
                status: RowStatus::Live,
                record: b"not a trade record",
            },
            None,
        )?;
        drop(store);

        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        assert_eq!(
            run.durable.unavailable_kind("damaged"),
            Some(Unavailable::Unloadable)
        );
        assert_eq!(
            run.durable.unavailable_kind(&setup_id),
            Some(Unavailable::Aborted)
        );
        assert_eq!(wallet.lock().await?.list_locked_utxos(), locked);
        Ok(())
    }

    /// The rows of the store with every value that a load or an abort could change, by type.
    fn dump(dir: &Path) -> Result<String> {
        let store = TradeStore::open(dir, &[7; 32])?;
        Ok(store.text_for_test(
            "SELECT coalesce(group_concat(rowid || typeof(trade_id) || hex(trade_id) || '/' || \
             typeof(status) || hex(status) || '/' || typeof(state_seq) || hex(state_seq) || '/' \
             || typeof(record) || hex(record)), '') FROM trades",
        )? + &store.text_for_test(
            "SELECT coalesce(group_concat(rowid || typeof(txid) || hex(txid) || '/' || \
             typeof(trade_id) || hex(trade_id) || '/' || typeof(entry) || hex(entry)), '') \
             FROM outbox",
        )?)
    }

    #[tokio::test]
    async fn a_setup_row_that_cannot_be_read_is_not_aborted_and_keeps_every_coin_lock() -> Result<()>
    {
        // It may be any trade's row, also a live one's whose status was damaged, so it is neither
        // answered as aborted nor taken as one that reserves no coin.
        let listed = setup_record(&[OutPoint::null()]).to_lower_hex_string();
        let one_byte_more = listed.replacen("0a24", "0a25", 1) + "00";
        let one_byte_more = format!("record = x'{one_byte_more}'");
        let unknown_field = format!("record = x'{listed}1001'");
        let unknown_field_aborted = format!("status = 'aborted', {unknown_field}");
        let mut failures = vec![];
        for damage in [
            "status = 'set up'",
            "status = CAST(status AS BLOB)",
            "state_seq = -1",
            "state_seq = 'zero'",
            "record = 'a text'",
            "record = x'ff'",
            // No outpoint, one with a byte too many, and a field that no SetupRecord has.
            "record = x'0a01ff'",
            &one_byte_more,
            &unknown_field,
            "status = 'aborted', record = x'ff'",
            &unknown_field_aborted,
            "status = 'aborted', record = 7",
            // A number that only a committed trade's row has.
            "state_seq = 1",
            "status = 'aborted', state_seq = 1, record = x''",
            // A live trade's row with another status word.
            "status = 'aborted', record = (SELECT record FROM trades WHERE status = 'live')",
            "status = 'setup', record = (SELECT record FROM trades WHERE status = 'live')",
        ] {
            let dir = tempfile::tempdir()?;
            let chain = Arc::new(chain::mock::MockChain::new());
            let (wallet, setup_id, locked) = Box::pin(store_with_a_setup(dir.path())).await?;
            let store = TradeStore::open(dir.path(), &[7; 32])?;
            assert!(store.write_setup_record(&setup_id, &setup_record(&locked))?);
            let live = Trade::set_up_with_coins(false, 2)?.seller.model;
            store.commit(
                &row(&live, 1, None, RowStatus::Live, &live.encode_record()),
                None,
            )?;
            store.execute_for_test(&format!(
                "UPDATE trades SET {damage} WHERE trade_id = '{setup_id}'"
            ))?;
            drop(store);
            let before = dump(dir.path())?;

            // Again at the next start, over the same row.
            for start in 1..=2 {
                let run = Run::new(dir.path(), &chain);
                let opened = run.durable.open(&run.models, &wallet).await;
                let found = run.durable.unavailable_kind(&setup_id);
                let kept = wallet.lock().await?.list_locked_utxos() == locked;
                let as_it_was = dump(dir.path())? == before;
                let live = run.models.get_trade_model(live.trade_id()).is_some();
                let released = run.durable.has_pending_releases();
                if opened.is_err()
                    || found != Some(Unavailable::Unloadable)
                    || !(kept && as_it_was && live)
                    || released
                {
                    failures.push(format!(
                        "{damage}, start {start}: {:?}, {found:?}, coins kept {kept}, row as it \
                         was {as_it_was}, live trade loaded {live}, releases {released}",
                        opened.err()
                    ));
                    break;
                }
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
        Ok(())
    }

    #[tokio::test]
    async fn a_row_damaged_after_a_failed_open_loaded_its_trade_takes_nothing_from_it() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let trade = Trade::set_up(true)?;
        let seller_id = trade.seller.model.trade_id();
        let mut test_wallet = trade.seller.wallet;
        // Of no loaded trade, so any sweep releases it.
        let unowned = test_wallet.add_confirmed_coin(Amount::from_sat(30_000))?;
        test_wallet.lock_utxo(unowned)?;
        let locked = test_wallet.list_locked_utxos();
        assert_eq!(locked.len(), 2);
        let wallet = StoreWallet::new(test_wallet);
        let run = Run::new(dir.path(), &chain);
        run.durable
            .open(&run.models, &StoreWallet::new(TestWallet::funded(9)))
            .await?;
        // A row that no open can read, before the one that only the retry cannot read.
        let store = run.durable.store().expect("open");
        let other = trade.buyer.model;
        store.commit(&row(&other, 1, None, RowStatus::Live, b"no record"), None)?;
        run.durable.commit(&trade.seller.model)?;
        drop(run);
        store.execute_for_test("ALTER TABLE outbox RENAME TO outbox_moved")?;

        let run = Run::new(dir.path(), &chain);
        assert!(run.durable.open(&run.models, &wallet).await.is_err());
        store.execute_for_test(
            "ALTER TABLE outbox_moved RENAME TO outbox; UPDATE trades SET status = 'x'",
        )?;
        run.durable.open(&run.models, &wallet).await?;
        assert_eq!(run.durable.unavailable_kind(seller_id), None);
        assert!(run.models.get_trade_model(seller_id).is_some());
        let other = run.durable.unavailable_kind(other.trade_id());
        assert_eq!(other, Some(Unavailable::Unloadable));
        assert!(!run.durable.is_settled(seller_id), "the row is in doubt");
        assert_eq!(wallet.lock().await?.list_locked_utxos(), locked);
        Ok(())
    }

    #[tokio::test]
    async fn a_retry_of_a_failed_open_judges_each_row_anew() -> Result<()> {
        // A trade whose row is repaired in between is served again, with every call.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let trade = Trade::set_up(true)?;
        let seller_id = trade.seller.model.trade_id();
        let wallet = StoreWallet::new(trade.seller.wallet);
        let run = Run::new(dir.path(), &chain);
        run.durable
            .open(&run.models, &StoreWallet::new(TestWallet::funded(9)))
            .await?;
        run.durable.commit(&trade.seller.model)?;
        let store = run.durable.store().expect("open");
        drop(run);
        store.execute_for_test(&format!(
            "ALTER TABLE outbox RENAME TO outbox_moved; UPDATE trades SET trade_id = 'renamed' \
             WHERE trade_id = '{seller_id}'"
        ))?;

        let run = Run::new(dir.path(), &chain);
        assert!(run.durable.open(&run.models, &wallet).await.is_err());
        for id in [seller_id, "renamed"] {
            let found = run.durable.unavailable_kind(id);
            assert_eq!(found, Some(Unavailable::Unloadable), "{id}");
        }
        store.execute_for_test(&format!(
            "ALTER TABLE outbox_moved RENAME TO outbox; UPDATE trades SET trade_id = '{seller_id}'"
        ))?;
        run.durable.open(&run.models, &wallet).await?;
        assert!(run.models.get_trade_model(seller_id).is_some());
        for id in [seller_id, "renamed"] {
            assert_eq!(run.durable.unavailable_kind(id), None, "{id}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_retry_of_a_failed_open_writes_no_row_that_it_cannot_read() -> Result<()> {
        // The coins of the setup that the failed open aborted are known from its good row and are
        // released. The row that is damaged since stays as it is.
        for damage in ["record = x'ff'", "record = 'a text'", "state_seq = -1"] {
            let dir = tempfile::tempdir()?;
            let chain = Arc::new(chain::mock::MockChain::new());
            let (wallet, setup_id, locked) = Box::pin(store_with_a_setup(dir.path())).await?;
            let store = TradeStore::open(dir.path(), &[7; 32])?;
            assert!(store.write_setup_record(&setup_id, &setup_record(&locked))?);
            store.execute_for_test("ALTER TABLE outbox RENAME TO outbox_moved")?;

            let run = Run::new(dir.path(), &chain);
            assert!(run.durable.open(&run.models, &wallet).await.is_err());
            assert_eq!(wallet.lock().await?.list_locked_utxos(), locked, "{damage}");
            store.execute_for_test(&format!(
                "ALTER TABLE outbox_moved RENAME TO outbox; UPDATE trades SET {damage}"
            ))?;
            let before = dump(dir.path())?;
            run.durable.open(&run.models, &wallet).await?;
            assert_eq!(wallet.lock().await?.list_locked_utxos(), [], "{damage}");
            assert!(!run.durable.has_pending_releases(), "{damage}");
            assert_eq!(dump(dir.path())?, before, "{damage}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn the_log_names_the_trade_and_the_column_and_nothing_of_the_row() -> Result<()> {
        use crate::protocol::trade_tests::{CapturedLog, secret_forms};

        // The log is that of the whole process, so the rows have ids that no other test has.
        let log = CapturedLog::global();
        let trade = Trade::set_up(true)?;
        let seller_id = trade.seller.model.trade_id();
        let secret = [0x5e, 0xc7, 0xe7, 0x5e, 0xc7, 0xe7];
        let hex = secret.to_lower_hex_string();
        let of_row = "A stored trade cannot be loaded.";
        let of_entry = "An outbox entry does not load: it is not sent.";
        let unnamed = "The trade id of a stored trade cannot be read: the trade is not loaded, and \
                       no new trade is set up, as it may have the same id.";
        let cases = [
            (format!("status = '{hex}'"), "status", "malformed"),
            (format!("state_seq = '{hex}'"), "state_seq", "malformed"),
            (format!("record = '{hex}'"), "record", "malformed"),
            (
                format!("record = x'{hex}'"),
                "record",
                "record is not a valid trade store message",
            ),
            (
                format!("record = x'{hex}', status = 'setup'"),
                "record",
                "not a setup's",
            ),
            (format!("trade_id = x'{hex}'"), "trade_id", ""),
        ];
        for (case, (damage, column, reason)) in cases.into_iter().enumerate() {
            let dir = tempfile::tempdir()?;
            let chain = Arc::new(chain::mock::MockChain::new());
            let wallet = StoreWallet::new(TestWallet::funded(0));
            let run = Run::new(dir.path(), &chain);
            run.durable.open(&run.models, &wallet).await?;
            run.durable.commit(&trade.seller.model)?;
            let store = run.durable.store().expect("open");
            drop(run);
            let (id, rowid, sender) = (
                format!("logged row {case}"),
                81_273_000 + case,
                format!("logged sender {case}"),
            );
            store.execute_for_test(&format!(
                "UPDATE trades SET trade_id = '{id}', rowid = {rowid} WHERE trade_id = \
                 '{seller_id}'; UPDATE trades SET {damage}; INSERT INTO outbox (rowid, txid, \
                 trade_id, entry) VALUES ({rowid}, x'{hex}', '{sender}', x'{hex}')"
            ))?;
            let before = log.contents().len();
            let run = Run::new(dir.path(), &chain);
            run.durable.open(&run.models, &wallet).await?;

            // The fields of an event are logged together, the message first.
            let row = if column == "trade_id" {
                format!("message={unnamed}\nrowid={rowid}\ncolumn={column:?}\n")
            } else {
                let found = format!("trade_id={id:?}\ncolumn={column:?}\nreason={reason:?}\n");
                format!("message={of_row}\n{found}")
            };
            let trade_ids = format!("trade_ids={{Some({sender:?})}}\n");
            let found = format!("{trade_ids}rowid={rowid}\ncolumn=\"entry\"\nqueued_anew=false\n");
            let entry = format!("message={of_entry}\n{found}");
            let log = log.contents();
            let logged = &log[before..];
            for event in [row, entry] {
                assert!(logged.contains(&(event + "level=ERROR\n")), "{logged}");
            }
            for form in secret_forms(&secret)? {
                let form = form.trim_matches(['[', ']']);
                assert!(!logged.contains(form), "{damage}: {form}");
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn the_log_names_the_txid_of_a_queue_entry_that_its_row_does_not_fit() -> Result<()> {
        use crate::protocol::trade_tests::CapturedLog;

        // It is the txid of the tx in the entry, which is public; what the row holds in its place
        // is not logged.
        let log = CapturedLog::global();
        let trade = Trade::set_up(true)?;
        let redirect = trade.buyer.model.my_redirect_tx()?;
        let txid = redirect.compute_txid();
        let id = trade.buyer.model.trade_id();
        for (rowid, damage, event) in [
            (
                81_274_000,
                "txid = x'5ec7'",
                format!(
                    "message=An outbox entry does not load: it is not sent.\n\
                     trade_ids={{Some({id:?})}}\ntxid={txid}\nrowid=81274000\ncolumn=\"txid\"\n"
                ),
            ),
            (
                81_274_001,
                "trade_id = 'another'",
                format!(
                    "message=An outbox row and its entry name two trades: the tx is sent.\n\
                     trade_id={id:?}\ntxid={txid}\nrowid=81274001\n"
                ),
            ),
        ] {
            let dir = tempfile::tempdir()?;
            let chain = Arc::new(chain::mock::MockChain::new());
            let wallet = StoreWallet::new(TestWallet::funded(0));
            let run = Run::new(dir.path(), &chain);
            run.durable.open(&run.models, &wallet).await?;
            run.durable.commit(&trade.buyer.model)?;
            run.engine.enqueue(&OutboxEntry {
                trade_id: id.to_owned(),
                submission: Submission::Single(redirect.clone()),
                parent_fee_rate: None,
                package_fee: None,
            })?;
            let store = run.durable.store().expect("open");
            drop(run);
            store.execute_for_test(&format!("UPDATE outbox SET rowid = {rowid}, {damage}"))?;
            let run = Run::new(dir.path(), &chain);
            run.durable.open(&run.models, &wallet).await?;
            assert!(log.contents().contains(&event), "{event}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_column_that_no_load_reads_stops_no_trade() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let trade = Trade::set_up(true)?;
        let seller_id = trade.seller.model.trade_id();
        let wallet = StoreWallet::new(TestWallet::funded(0));
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        run.durable.commit(&trade.seller.model)?;
        drop(run);
        for column in [
            "role",
            "protocol_version",
            "network",
            "state",
            "error_state",
        ] {
            let store = TradeStore::open(dir.path(), &[7; 32])?;
            store.execute_for_test(&format!("UPDATE trades SET {column} = x'ff'"))?;
            drop(store);
            let before = dump(dir.path())?;
            let run = Run::new(dir.path(), &chain);
            run.durable.open(&run.models, &wallet).await?;
            assert!(
                run.durable.unavailable_kind(seller_id).is_none(),
                "{column}"
            );
            assert!(!run.durable.is_degraded(seller_id), "{column}");
            assert_eq!(
                stored_record(&run, seller_id),
                Some(trade.seller.model.encode_record()),
                "{column}"
            );
            drop(run);
            assert_eq!(dump(dir.path())?, before, "{column}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_live_row_with_the_number_zero_is_watched_and_committed() -> Result<()> {
        // No commit writes it. The trade is defended all the same, as its record is sound.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let mut seller = Trade::set_up(true)?.seller.model;
        let id = seller.trade_id().to_owned();
        let wallet = StoreWallet::new(TestWallet::funded(0));
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        run.durable.commit(&seller)?;
        let store = run.durable.store().expect("open");
        drop(run);
        store.execute_for_test("UPDATE trades SET state_seq = 0")?;

        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        assert!(run.models.get_trade_model(&id).is_some());
        assert!(run.engine.is_tracking(&id));
        assert!(!run.durable.is_degraded(&id));
        assert!(run.durable.is_settled(&id));
        seller.set_start_height(seller.start_height() + 1);
        run.durable.commit(&seller)?;
        let row = store.trade(&id)?.expect("a row");
        assert!(is_live_row(&row, 1, &seller.encode_record()));
        Ok(())
    }

    #[tokio::test]
    async fn a_record_under_another_trade_id_quarantines_both_ids() -> Result<()> {
        // The trade of the record is not answered as unknown, so no new one takes its id.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let trade = Trade::set_up(true)?;
        let buyer_id = trade.buyer.model.trade_id();
        let seller_id = trade.seller.model.trade_id();
        let wallet = StoreWallet::new(TestWallet::funded(0));
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        run.durable.commit(&trade.buyer.model)?;
        run.durable.commit(&trade.seller.model)?;
        let store = run.durable.store().expect("open");
        drop(run);
        store.execute_for_test(&format!(
            "UPDATE trades SET trade_id = 'renamed' WHERE trade_id = '{seller_id}'"
        ))?;
        let before = dump(dir.path())?;

        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        for id in ["renamed", seller_id] {
            assert_eq!(
                run.durable.unavailable_kind(id),
                Some(Unavailable::Unloadable),
                "{id}"
            );
            assert!(run.models.get_trade_model(id).is_none(), "{id}");
        }
        assert!(run.models.get_trade_model(buyer_id).is_some());
        assert_eq!(run.durable.unavailable_kind("unknown"), None);
        drop(run);
        assert_eq!(dump(dir.path())?, before);

        // A row with the record of a trade that has a row of its own takes nothing from it,
        // whichever of the two is read first.
        for copy in [
            "",
            "UPDATE trades SET rowid = -1 WHERE trade_id = 'renamed'",
        ] {
            store.execute_for_test(&format!(
                "UPDATE trades SET record = (SELECT record FROM trades WHERE trade_id = \
                 '{buyer_id}') WHERE trade_id = 'renamed'; {copy}"
            ))?;
            let run = Run::new(dir.path(), &chain);
            run.durable.open(&run.models, &wallet).await?;
            assert_eq!(run.durable.unavailable_kind(buyer_id), None, "{copy}");
            assert!(run.models.get_trade_model(buyer_id).is_some(), "{copy}");
            assert_eq!(
                run.durable.unavailable_kind("renamed"),
                Some(Unavailable::Unloadable),
                "{copy}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_fault_of_the_whole_store_still_fails_the_open() -> Result<()> {
        // No row is taken for a malformed one then, and none is served.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let trade = Trade::set_up(true)?;
        let wallet = StoreWallet::new(TestWallet::funded(0));
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        run.durable.commit(&trade.buyer.model)?;
        run.durable.commit(&trade.seller.model)?;
        drop(run);
        let file = std::fs::read(dir.path().join(crate::trade_store::STORE_FILE))?;

        for fault in [
            "wrong key",
            "PRAGMA user_version = 2",
            "DROP TABLE trades",
            "ALTER TABLE trades RENAME COLUMN status TO renamed",
            "DROP TABLE outbox",
            // An error in the second row of two, once the first was read.
            "ALTER TABLE trades RENAME TO t; CREATE VIEW trades AS SELECT rowid AS rowid, \
             trade_id, iif(rowid = 2, abs(rowid - 9223372036854775807 - 3), status) AS status, \
             state_seq, record FROM t",
        ] {
            let dir = tempfile::tempdir()?;
            if fault == "wrong key" {
                drop(TradeStore::open(dir.path(), &[8; 32])?);
            } else {
                std::fs::write(dir.path().join(crate::trade_store::STORE_FILE), &file)?;
                TradeStore::open(dir.path(), &[7; 32])?.execute_for_test(fault)?;
            }
            let run = Run::new(dir.path(), &chain);
            let failed = run.durable.open(&run.models, &wallet).await;
            assert_eq!(reason(&failed), Some(Reason::StoreFailure), "{fault}");
            assert!(run.durable.store().is_none(), "{fault}");
            assert!(lock(&run.durable.unavailable).is_empty(), "{fault}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_page_that_sqlite_cannot_read_never_leaves_a_trade_out() -> Result<()> {
        // It says nothing of the rows in it, so none is taken for a malformed one.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let trade = Trade::set_up(true)?;
        let wallet = StoreWallet::new(TestWallet::funded(0));
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        let deposit = trade
            .buyer
            .model
            .signed_deposit_tx_with(trade.seller.model.deposit_psbt()?.clone())?;
        run.durable.commit(&trade.buyer.model)?;
        run.durable.commit(&trade.seller.model)?;
        // An entry that takes more than a page.
        let mut queued = deposit;
        queued.input[0].witness.push([1; 10_000]);
        run.engine.enqueue(&OutboxEntry {
            trade_id: trade.seller.model.trade_id().to_owned(),
            submission: Submission::Single(queued.clone()),
            parent_fee_rate: None,
            package_fee: None,
        })?;
        let store = run.durable.store().expect("open");
        let page_size: usize = store
            .text_for_test("SELECT CAST(page_size AS TEXT) FROM pragma_page_size()")?
            .parse()?;
        drop((run, store));
        let file = std::fs::read(dir.path().join(crate::trade_store::STORE_FILE))?;

        let pages = file.len() / page_size;
        let mut cases = vec![];
        for page in 1..pages {
            let mut damaged = file.clone();
            damaged[page * page_size + page_size / 2] ^= 1;
            cases.push((format!("page {page}"), damaged));
            // Cut as an interrupted copy is: before the page and within it.
            let (start, half) = (page * page_size, page * page_size + page_size / 2);
            cases.push((format!("cut at page {page}"), file[..start].to_vec()));
            cases.push((format!("cut in page {page}"), file[..half].to_vec()));
        }
        let mut failed = BTreeMap::new();
        for (case, damaged) in cases {
            let dir = tempfile::tempdir()?;
            std::fs::write(dir.path().join(crate::trade_store::STORE_FILE), damaged)?;
            let run = Run::new(dir.path(), &chain);
            let opened = run.durable.open(&run.models, &wallet).await;
            assert!(lock(&run.durable.unavailable).is_empty(), "{case}");
            if opened.is_ok() {
                assert_eq!(lock(&run.models).len(), 2, "{case}");
                let entries = run.durable.outbox.as_ref().expect("a store").entries();
                assert_eq!(entries.len(), 1, "{case}");
                assert_eq!(*entries[0].submission.main_tx(), queued, "{case}");
            } else {
                assert_eq!(reason(&opened), Some(Reason::StoreFailure), "{case}");
                assert!(run.durable.store().is_none(), "{case}");
                let kind = case.split(char::is_numeric).next().unwrap_or("").to_owned();
                *failed.entry(kind).or_insert(0) += 1;
            }
        }
        // Damaged pages of the two indexes are not read by the load; a cut file lacks a page of
        // the last row.
        assert!(
            failed["page "] > 6,
            "pages of the rows are read: {failed:?}"
        );
        assert_eq!(failed["cut at page "], pages - 1, "{failed:?}");
        assert_eq!(failed["cut in page "], pages - 1, "{failed:?}");
        Ok(())
    }

    #[tokio::test]
    async fn a_malformed_outbox_row_is_sent_only_as_its_txid_and_drops_no_other_trades_tx()
    -> Result<()> {
        let mut trade = Trade::set_up(true)?;
        let mut test_wallet = std::mem::replace(&mut trade.buyer.wallet, TestWallet::funded(9));
        // Of no trade and no entry that loads, as the coin of a CPFP child in the damaged row is.
        let unowned = test_wallet.add_confirmed_coin(Amount::from_sat(30_000))?;
        let wallet = StoreWallet::new(test_wallet);
        let buyer_id = trade.buyer.model.trade_id();
        let seller_id = trade.seller.model.trade_id();
        let deposit = trade
            .buyer
            .model
            .signed_deposit_tx_with(trade.seller.model.deposit_psbt()?.clone())?;
        let redirect = trade.buyer.model.my_redirect_tx()?.clone();
        let entry = |trade_id: &str, tx: &Transaction| OutboxEntry {
            trade_id: trade_id.to_owned(),
            submission: Submission::Single(tx.clone()),
            parent_fee_rate: None,
            package_fee: None,
        };
        let mut failures = vec![];
        let both = BTreeSet::from([redirect.compute_txid(), deposit.compute_txid()]);
        let other = BTreeSet::from([deposit.compute_txid()]);
        // With what is sent, and which of the buyer, the seller and `another` are degraded: the
        // trade that the row is of, but not if its tx is sent or if the trade cannot be told.
        let none = [false; 3];
        let buyers = [true, false, false];
        let others = "entry = (SELECT entry FROM outbox WHERE rowid = 2)";
        for (damage, due, degraded) in [
            ("txid = 'a text'", &other, buyers),
            ("txid = CAST(x'ff' AS TEXT)", &other, buyers),
            ("txid = 7", &other, buyers),
            ("txid = substr(txid, 2)", &other, buyers),
            (
                "txid = CAST(x'000000000000' || substr(txid, 7) AS BLOB)",
                &other,
                buyers,
            ),
            ("trade_id = x'ff'", &both, none),
            ("trade_id = CAST(x'ff' AS TEXT)", &both, none),
            ("trade_id = 'another'", &both, none),
            ("entry = 'a text'", &other, buyers),
            ("entry = 7", &other, buyers),
            ("entry = x'ff'", &other, buyers),
            (
                "entry = substr(entry, 1, length(entry) - 5)",
                &other,
                buyers,
            ),
            ("entry = 7, trade_id = x'ff'", &other, none),
            // The trade ids of the row and of its entry differ, and either may be the damaged one,
            // unless the tx of the entry is loaded from its own row.
            (others, &other, buyers),
            (
                &format!("{others} WHERE rowid = 1; DELETE FROM outbox WHERE rowid = 2 --"),
                &BTreeSet::new(),
                [true, true, false],
            ),
            (
                "txid = 7, trade_id = 'another'",
                &other,
                [true, false, true],
            ),
        ] {
            let dir = tempfile::tempdir()?;
            let chain = Arc::new(chain::mock::MockChain::new());
            let run = Run::new(dir.path(), &chain);
            run.durable
                .open(&run.models, &StoreWallet::new(TestWallet::funded(9)))
                .await?;
            run.durable.commit(&trade.buyer.model)?;
            run.durable.commit(&trade.seller.model)?;
            run.engine.enqueue(&entry(buyer_id, &redirect))?;
            run.engine.enqueue(&entry(seller_id, &deposit))?;
            let store = run.durable.store().expect("open");
            drop(run);
            store.execute_for_test(&format!("UPDATE outbox SET {damage} WHERE rowid = 1"))?;
            drop(store);
            let before = dump(dir.path())?;
            wallet.lock().await?.lock_utxo(unowned)?;
            let locked = wallet.lock().await?.list_locked_utxos();

            let run = Run::new(dir.path(), &chain);
            if let Err(e) = run.durable.open(&run.models, &wallet).await {
                failures.push(format!("{damage}: {}", e.message()));
                continue;
            }
            run.engine.sync(&NoKeys).await?;
            let sent: BTreeSet<_> = chain
                .submissions()
                .iter()
                .map(|s| s.main_tx().compute_txid())
                .collect();
            let found = [buyer_id, seller_id, "another"].map(|id| run.durable.is_degraded(id));
            let loaded = [buyer_id, seller_id].map(|id| run.models.get_trade_model(id).is_some());
            let kept = wallet.lock().await?.list_locked_utxos() == locked;
            let as_it_was = dump(dir.path())? == before;
            if sent != *due || found != degraded || loaded != [true, true] || !(kept && as_it_was) {
                failures.push(format!(
                    "{damage}: sent {sent:?}, degraded {found:?}, loaded {loaded:?}, coins \
                     kept {kept}, rows as they were {as_it_was}"
                ));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
        Ok(())
    }

    #[tokio::test]
    async fn a_trade_whose_deposit_inputs_cannot_be_read_keeps_every_coin_lock() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let (wallet, _, locked) = Box::pin(store_with_a_setup(dir.path())).await?;

        let run = Run::new(dir.path(), &chain);
        // A model with no deposit PSBT stands for one whose inputs cannot be read.
        let unreadable = TradeModel::new(
            "unreadable".to_owned(),
            Role::SellerAsMaker,
            Network::Regtest,
        );
        assert!(unreadable.deposit_inputs().is_err());
        assert!(run.models.add_trade_model(unreadable));
        run.durable.open(&run.models, &wallet).await?;
        assert_eq!(wallet.lock().await?.list_locked_utxos(), locked);
        drop(run);

        // Without it, the next start releases the coin of the aborted setup.
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        assert_eq!(wallet.lock().await?.list_locked_utxos(), vec![]);
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_commit_fails_the_step_and_puts_the_trade_back() -> Result<()> {
        // INV-0004-01: nothing of an uncommitted step leaves, and the model is the committed one.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let mut trade = Trade::set_up(true)?;
        let run = Run::new(dir.path(), &chain);
        run.durable
            .open(&run.models, &StoreWallet::new(TestWallet::funded(0)))
            .await?;
        run.durable.commit(&trade.seller.model)?;
        let committed = trade.seller.model.encode_record();

        run.durable.store().expect("open").fail_commits()?;
        trade.release_swap_partial_signature()?;
        let step = run.durable.finish(&mut trade.seller.model, Ok("payload"));
        assert_eq!(reason(&step), Some(Reason::StoreFailure));
        assert_eq!(trade.seller.model.state(), TradeState::Deposit);
        assert_eq!(trade.seller.model.encode_record(), committed);
        assert_eq!(run.durable.state_seq(trade.seller.model.trade_id()), 1);
        Ok(())
    }

    #[tokio::test]
    async fn a_daemon_with_an_old_view_of_a_trade_never_puts_it_back() -> Result<()> {
        // Two daemons on one directory: the one whose view is older fails its commit, and the
        // newer record stays.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let mut trade = Trade::set_up(true)?;
        let seller_id = trade.seller.model.trade_id().to_owned();
        let wallet = StoreWallet::new(TestWallet::funded(0));
        let first = Run::new(dir.path(), &chain);
        first.durable.open(&first.models, &wallet).await?;
        first.durable.commit(&trade.seller.model)?;
        let second = Run::new(dir.path(), &chain);
        second.durable.open(&second.models, &wallet).await?;
        assert_eq!(second.durable.state_seq(&seller_id), 1);

        trade.release_swap_partial_signature()?;
        first.durable.commit(&trade.seller.model)?;
        let behind = second.models.get_trade_model(&seller_id).expect("reloaded");
        let step = {
            let mut behind = behind.lock().expect("not poisoned");
            let start_height = behind.start_height();
            behind.set_start_height(start_height + 1);
            second.durable.finish(&mut behind, Ok(()))
        };
        assert_eq!(reason(&step), Some(Reason::StoreFailure));
        drop((first, second));

        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        assert_eq!(run.durable.state_seq(&seller_id), 2);
        assert_eq!(
            stored_record(&run, &seller_id),
            Some(trade.seller.model.encode_record())
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_commit_found_on_disk_is_taken_and_one_of_another_writer_is_refused() -> Result<()> {
        // A commit whose outcome was unknown (the row was written, the commit reported an
        // error) is found on disk at the retry and taken, so the trade goes on. A row that
        // another writer moved on keeps failing the trade's steps.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let mut trade = Trade::set_up(true)?;
        let seller_id = trade.seller.model.trade_id().to_owned();
        let run = Run::new(dir.path(), &chain);
        run.durable
            .open(&run.models, &StoreWallet::new(TestWallet::funded(0)))
            .await?;
        run.durable.commit(&trade.seller.model)?;
        trade.release_swap_partial_signature()?;
        let seller = &mut trade.seller.model;
        let other = TradeStore::open(dir.path(), &[7; 32])?;
        let record = seller.encode_record();
        other.commit(&row(seller, 2, None, RowStatus::Live, &record), Some(1))?;

        run.durable.commit(seller)?;
        assert_eq!(run.durable.state_seq(&seller_id), 2);
        seller.set_start_height(seller.start_height() + 1);
        run.durable.commit(seller)?;
        assert_eq!(run.durable.state_seq(&seller_id), 3);

        let mut moved = TradeModel::decode_record(&seller.encode_record())?;
        moved.set_start_height(moved.start_height() + 1);
        let moved = moved.encode_record();
        other.commit(&row(seller, 4, None, RowStatus::Live, &moved), Some(3))?;
        for _ in 0..2 {
            seller.set_start_height(seller.start_height() + 2);
            let step = run.durable.commit(seller);
            assert_eq!(reason(&step), Some(Reason::StoreFailure));
            assert_eq!(run.durable.state_seq(&seller_id), 3);
        }
        assert_eq!(
            other.trade(&seller_id)?.map(|t| (t.state_seq, t.record)),
            Some((4, moved))
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_commit_keeps_a_received_key_share() -> Result<()> {
        // ADR-0004 D3: the seller's share (message F) reaches the buyer, whose commit fails. The
        // step fails and the buyer is put back to its committed state, but keeps the share, and
        // its next commit stores it: the seller does not send it again.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let mut trade = Trade::set_up(true)?;
        trade.release_swap_partial_signature()?;
        let seller = &mut trade.seller.model;
        seller.compute_signed_swap_tx()?;
        seller.set_seller_ready_to_release()?;
        let share = *seller.my_private_key_share_for_peer_output()?;
        let buyer_id = trade.buyer.model.trade_id().to_owned();
        let wallet = StoreWallet::new(TestWallet::funded(0));
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        run.durable.commit(&trade.buyer.model)?;

        let store = run.durable.store().expect("open");
        store.fail_commits()?;
        let buyer = &mut trade.buyer;
        let close = |model: &mut TradeModel, wallet: &mut TestWallet| -> Result<(), Status> {
            model.set_penalty_tx_fee_rate(None)?;
            model.compute_unsigned_penalty_tx()?;
            model.set_peer_private_key_share_for_my_output(share)?;
            model.aggregate_private_keys_for_my_output()?;
            model.compute_signed_penalty_tx()?;
            model.close_trade(ClosureType::Cooperative, wallet)?;
            Ok(())
        };
        let closed = close(&mut buyer.model, &mut buyer.wallet);
        let step = run.durable.finish(&mut buyer.model, closed);
        assert_eq!(reason(&step), Some(Reason::StoreFailure));
        assert_eq!(buyer.model.state(), TradeState::BuyerReadyToRelease);
        assert!(
            matches!(buyer.model.peer_private_key_share_for_my_output(), Some(s) if s == share)
        );

        store.heal_commits()?;
        run.durable.commit(&buyer.model)?;
        drop(run);
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        let stored = run.models.get_trade_model(&buyer_id).expect("reloaded");
        let stored = stored.lock().expect("not poisoned");
        assert!(matches!(stored.peer_private_key_share_for_my_output(), Some(s) if s == share));
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_first_commit_returns_nothing_and_a_retry_commits() -> Result<()> {
        // INV-0004-01, `Init` row: the model that `SignDepositTx` moved to `Deposit` cannot be
        // put back (its nonces are spent), so it stays uncommitted, the step returns no payload,
        // and the next step commits it first.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let mut trade = Trade::set_up(true)?;
        let seller_id = trade.seller.model.trade_id().to_owned();
        let run = Run::new(dir.path(), &chain);
        run.durable
            .open(&run.models, &StoreWallet::new(TestWallet::funded(0)))
            .await?;
        run.durable.add_setup(&trade.seller.model)?;
        let store = run.durable.store().expect("open");
        store.fail_commits()?;
        let step = run
            .durable
            .finish(&mut trade.seller.model, Ok("deposit PSBT"));
        assert_eq!(reason(&step), Some(Reason::StoreFailure));
        assert_eq!(trade.seller.model.state(), TradeState::Deposit);
        assert!(!run.durable.is_stored(&seller_id), "still a setup");
        assert_eq!(run.durable.state_seq(&seller_id), 0);

        store.heal_commits()?;
        let step = run
            .durable
            .finish(&mut trade.seller.model, Ok("deposit PSBT"));
        assert_eq!(step.ok(), Some("deposit PSBT"));
        assert!(run.durable.is_stored(&seller_id));
        assert_eq!(run.durable.state_seq(&seller_id), 1);
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_step_is_undone_from_the_committed_record() -> Result<()> {
        // D3, INV-0009-30: a step that fails after a change leaves the trade as last committed,
        // in memory and in the store, so a corrected retry finds no half-applied step.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let mut trade = Trade::set_up(true)?;
        let seller_id = trade.seller.model.trade_id().to_owned();
        let run = Run::new(dir.path(), &chain);
        let wallet = StoreWallet::new(TestWallet::funded(0));
        run.durable.open(&run.models, &wallet).await?;
        run.durable.commit(&trade.seller.model)?;
        let committed = trade.seller.model.encode_record();
        trade.release_swap_partial_signature()?;
        let step: Result<(), Status> = run.durable.finish(
            &mut trade.seller.model,
            Err(Status::invalid_argument("a later check failed")),
        );
        assert_eq!(step.err().map(|s| s.code()), Some(Code::InvalidArgument));
        assert_eq!(trade.seller.model.state(), TradeState::Deposit);
        assert_eq!(trade.seller.model.encode_record(), committed);
        assert_eq!(run.durable.state_seq(&seller_id), 1);
        drop(run);

        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        assert_eq!(stored_record(&run, &seller_id), Some(committed));
        Ok(())
    }

    #[tokio::test]
    async fn a_received_key_share_outlives_a_failed_step() -> Result<()> {
        // INV-0004-22: the seller's share (message F) reaches the buyer, whose step then fails.
        // The step is undone, but the share is kept and committed, with the full key it gives.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let mut trade = Trade::set_up(true)?;
        trade.release_swap_partial_signature()?;
        let seller = &mut trade.seller.model;
        seller.compute_signed_swap_tx()?;
        seller.set_seller_ready_to_release()?;
        let share = *seller.my_private_key_share_for_peer_output()?;
        let buyer_id = trade.buyer.model.trade_id().to_owned();
        let wallet = StoreWallet::new(TestWallet::funded(0));
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        run.durable.commit(&trade.buyer.model)?;

        let buyer = &mut trade.buyer.model;
        let step = (|| -> Result<(), Status> {
            buyer.set_peer_private_key_share_for_my_output(share)?;
            buyer.set_penalty_tx_fee_rate(None)?;
            Err(Status::failed_precondition("a later check failed"))
        })();
        let step = run.durable.finish(buyer, step);
        assert_eq!(step.err().map(|s| s.code()), Some(Code::FailedPrecondition));
        assert_eq!(buyer.state(), TradeState::BuyerReadyToRelease);
        assert!(matches!(buyer.peer_private_key_share_for_my_output(), Some(s) if s == share));
        assert_eq!(
            run.durable.state_seq(&buyer_id),
            2,
            "the share is committed"
        );
        drop(run);

        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        let stored = run.models.get_trade_model(&buyer_id).expect("reloaded");
        let mut stored = stored.lock().expect("not poisoned");
        assert!(matches!(stored.peer_private_key_share_for_my_output(), Some(s) if s == share));
        assert!(
            stored.aggregate_private_keys_for_my_output().is_ok(),
            "the full key can be formed"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_trade_whose_outbox_entry_does_not_load_is_served_as_degraded() -> Result<()> {
        // The entry is not sent, so the trade is told apart from a healthy one; the others and
        // the store stay usable.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let trade = Trade::set_up(true)?;
        let seller_id = trade.seller.model.trade_id().to_owned();
        let buyer_id = trade.buyer.model.trade_id().to_owned();
        let wallet = StoreWallet::new(TestWallet::funded(0));
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        run.durable.commit(&trade.seller.model)?;
        run.durable.commit(&trade.buyer.model)?;
        run.durable
            .store()
            .expect("open")
            .execute_for_test(&format!(
                "INSERT INTO outbox (txid, trade_id, entry) VALUES (x'{}', '{seller_id}', x'ff')",
                "09".repeat(32)
            ))?;
        drop(run);

        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        assert!(run.durable.is_degraded(&seller_id));
        assert!(
            run.models.get_trade_model(&seller_id).is_some(),
            "still served"
        );
        assert!(run.engine.is_tracking(&seller_id), "still watched");
        assert!(!run.durable.is_degraded(&buyer_id));
        Ok(())
    }

    #[tokio::test]
    async fn a_restart_submits_the_queued_txs_again() -> Result<()> {
        // INV-0004-14 through the daemon: an outbox entry of the last run is watched and sent
        // at the next sync, with no new block. INV-0005-11: a crash after the outbox put and
        // before the submission leaves a tx that the next run submits.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let trade = Trade::set_up(true)?;
        let wallet = StoreWallet::new(TestWallet::funded(0));
        let deposit = trade
            .buyer
            .model
            .signed_deposit_tx_with(trade.seller.model.deposit_psbt()?.clone())?;
        let entry = OutboxEntry {
            trade_id: trade.seller.model.trade_id().to_owned(),
            submission: Submission::Single(deposit.clone()),
            parent_fee_rate: None,
            package_fee: None,
        };
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        run.durable.commit(&trade.seller.model)?;
        run.engine.enqueue(&entry)?;
        drop(run);

        // The daemon syncs while the wallet is still locked, so the store opens after a sync.
        let run = Run::new(dir.path(), &chain);
        run.engine.sync(&NoKeys).await?;
        run.durable.open(&run.models, &wallet).await?;
        assert!(run.engine.is_queued(deposit.compute_txid()));
        run.engine.sync(&NoKeys).await?;
        assert!(
            chain.in_mempool(deposit.compute_txid()),
            "sent with no new block"
        );
        run.engine.sync(&NoKeys).await?;
        assert_eq!(chain.submissions().len(), 1, "sent once");

        // Once final, the entry leaves the store too.
        chain.mine_blocks(FINAL_DEPTH);
        run.engine.sync(&NoKeys).await?;
        drop(run);
        let outbox = StoreOutbox::default();
        let restored = outbox.attach(Arc::new(TradeStore::open(dir.path(), &[7; 32])?))?;
        assert_eq!(restored.entries, vec![]);
        Ok(())
    }

    #[tokio::test]
    async fn a_tx_the_node_took_before_a_crash_is_resubmitted_as_sent_after_the_restart()
    -> Result<()> {
        use chain::observe::{BroadcastOutcome, Broadcaster as _};

        // INV-0005-11, the crash window after the submission of ADR-0005 D8: the node took the
        // tx, but the outcome lived in memory only (`note_send`), so the entry of the next run
        // has none. Its resubmission is answered as already in the mempool, or as already
        // confirmed by a node that is ahead of the scan: either is a send, with no alert, no
        // second copy at the node, and the entry stays queued until the tx is final.
        for already in [
            BroadcastOutcome::AlreadyInMempool,
            BroadcastOutcome::AlreadyConfirmed,
        ] {
            let dir = tempfile::tempdir()?;
            let chain = Arc::new(chain::mock::MockChain::new());
            let trade = Trade::set_up(true)?;
            let trade_id = trade.seller.model.trade_id().to_owned();
            let wallet = StoreWallet::new(TestWallet::funded(0));
            let deposit = trade
                .buyer
                .model
                .signed_deposit_tx_with(trade.seller.model.deposit_psbt()?.clone())?;
            let txid = deposit.compute_txid();
            let entry = OutboxEntry {
                trade_id: trade_id.clone(),
                submission: Submission::Single(deposit.clone()),
                parent_fee_rate: None,
                package_fee: None,
            };
            let run = Run::new(dir.path(), &chain);
            run.durable.open(&run.models, &wallet).await?;
            run.durable.commit(&trade.seller.model)?;
            run.engine.enqueue(&entry)?;
            assert_eq!(
                chain.submit(&entry.submission).await,
                BroadcastOutcome::Accepted
            );
            drop(run);

            let run = Run::new(dir.path(), &chain);
            run.durable.open(&run.models, &wallet).await?;
            assert_eq!(
                run.engine.last_send(txid),
                None,
                "the outcome died with the run"
            );
            if already == BroadcastOutcome::AlreadyConfirmed {
                chain.script_outcome(Some(already.clone()));
            }
            run.engine.sync(&NoKeys).await?;
            run.engine.sync(&NoKeys).await?;
            chain.script_outcome(None);
            assert_eq!(
                chain.submissions().len(),
                2,
                "{already:?}: resubmitted once"
            );
            assert_eq!(
                run.engine.last_send(txid),
                Some(crate::chain_engine::SendOutcome::Sent),
                "{already:?}"
            );
            assert!(
                run.engine.is_queued(txid),
                "{already:?}: queued until final"
            );
            let status = run.engine.subscribe(&trade_id).borrow().clone();
            let alerts = status.map(|s| s.alerts).unwrap_or_default();
            assert_eq!(alerts, Vec::<String>::new(), "{already:?}");

            chain.mine_with(vec![deposit]);
            chain.mine_blocks(FINAL_DEPTH - 1);
            run.engine.sync(&NoKeys).await?;
            assert!(!run.engine.is_queued(txid), "{already:?}: final");
        }
        Ok(())
    }

    #[tokio::test]
    async fn the_open_keeps_the_coins_of_queued_cpfp_children_locked_and_fails_closed() -> Result<()>
    {
        // A CPFP child stays queued until it is final, so its wallet coin is not a stray lock;
        // with an entry that does not load, no lock can be told apart, so none is released.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let trade = Trade::set_up(true)?;
        let mut test_wallet = TestWallet::funded(0);
        let child_coin = test_wallet.add_confirmed_coin(Amount::from_sat(40_000))?;
        let stray_coin = test_wallet.add_confirmed_coin(Amount::from_sat(30_000))?;
        let wallet = StoreWallet::new(test_wallet);
        let parent = trade.seller.model.my_warning_tx()?.tx;
        let child = Transaction {
            version: bdk_wallet::bitcoin::transaction::Version(3),
            lock_time: bdk_wallet::bitcoin::absolute::LockTime::ZERO,
            input: [OutPoint::new(parent.compute_txid(), 1), child_coin]
                .into_iter()
                .map(|previous_output| bdk_wallet::bitcoin::TxIn {
                    previous_output,
                    ..Default::default()
                })
                .collect(),
            output: vec![],
        };
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        run.durable.commit(&trade.seller.model)?;
        run.engine.enqueue(&OutboxEntry {
            trade_id: trade.seller.model.trade_id().to_owned(),
            submission: Submission::Package { parent, child },
            parent_fee_rate: None,
            package_fee: None,
        })?;
        drop(run);
        let lock_both = |w: &mut TradeWalletGuard<'_>| -> Result<()> {
            w.lock_utxo(child_coin)?;
            w.lock_utxo(stray_coin)?;
            Ok(())
        };
        lock_both(&mut wallet.lock().await?)?;

        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        let locked = wallet.lock().await?.list_locked_utxos();
        assert!(locked.contains(&child_coin), "the queued child's coin");
        assert!(!locked.contains(&stray_coin), "a stray lock is released");
        // A lock lost between the enqueue and the lock is set again at the next open.
        drop(run);
        wallet.lock().await?.unlock_utxo(child_coin)?;
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        assert!(
            wallet.lock().await?.is_utxo_locked(child_coin),
            "the queued child's coin is locked again"
        );
        run.durable
            .store()
            .expect("open")
            .execute_for_test(&format!(
                "INSERT INTO outbox (txid, trade_id, entry) VALUES (x'{}', 'other', x'ff')",
                "09".repeat(32)
            ))?;
        drop(run);
        lock_both(&mut wallet.lock().await?)?;

        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        let locked = wallet.lock().await?.list_locked_utxos();
        assert!(
            locked.contains(&stray_coin),
            "nothing released with a damaged entry"
        );
        Ok(())
    }

    #[tokio::test]
    async fn the_open_ends_the_reserve_holds_of_ended_trades_and_restores_live_ones() -> Result<()>
    {
        // ADR-0003 D4 (e): the hold of a setup that the restart aborted (a failure before the
        // deposit) and of a released reserve ends; a live trade's hold that the wallet lost is
        // taken again; nothing else is released.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let trade = Trade::set_up_with_reserves(true, 1)?;
        let trade_id = trade.seller.model.trade_id().to_owned();
        let reserve = trade
            .seller
            .model
            .redirect_reserve()?
            .expect("a reserve")
            .outpoint;
        let wallet = StoreWallet::new(TestWallet::funded(0));
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        run.durable.commit(&trade.seller.model)?;
        let setup = TradeModel::new("aborted".into(), Role::BuyerAsTaker, Network::Regtest);
        run.durable.add_setup(&setup)?;
        drop(run);
        let aborted_coin = OutPoint::new(
            bdk_wallet::bitcoin::hashes::Hash::from_byte_array([9; 32]),
            9,
        );
        wallet
            .lock()
            .await?
            .reserve_utxos("aborted", &[aborted_coin])?;

        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        assert_eq!(
            wallet.lock().await?.reserved_utxos(),
            vec![(reserve, trade_id.clone())]
        );
        assert!(!wallet.lock().await?.is_utxo_locked(aborted_coin));
        let model = run.models.get_trade_model(&trade_id).expect("loaded");
        {
            let mut model = model.lock().expect("not poisoned");
            assert!(model.release_redirect_reserve());
            run.durable.commit(&model)?;
        }
        drop(run);

        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        assert_eq!(wallet.lock().await?.reserved_utxos(), vec![]);
        assert!(!wallet.lock().await?.is_utxo_locked(reserve));
        Ok(())
    }

    #[tokio::test]
    async fn a_lost_reserve_hold_is_taken_again_whatever_else_cannot_be_read() -> Result<()> {
        // A hold is only a lock, so it waits for nothing: the row that cannot be read stays, and a
        // later deposit or send could take the reserve. What ends a hold or a lock still waits.
        for damage in [
            "UPDATE trades SET status = 'x' WHERE trade_id = 'other'",
            "DELETE FROM trades WHERE trade_id = 'other'; INSERT INTO outbox (txid, trade_id, \
             entry) VALUES (x'09', 'other', x'ff')",
            // The trade's own deposit inputs cannot be read.
            "DELETE FROM trades WHERE trade_id = 'other'",
        ] {
            let dir = tempfile::tempdir()?;
            let chain = Arc::new(chain::mock::MockChain::new());
            let trade = Trade::set_up_with_reserves(true, 1)?;
            let trade_id = trade.seller.model.trade_id().to_owned();
            let reserve = trade.seller.model.redirect_reserve()?.expect("a reserve");
            let mut test_wallet = TestWallet::funded(0);
            let coin = test_wallet.add_confirmed_coin(Amount::from_sat(30_000))?;
            let stray = test_wallet.add_confirmed_coin(Amount::from_sat(30_000))?;
            let wallet = StoreWallet::new(test_wallet);
            let run = Run::new(dir.path(), &chain);
            run.durable.open(&run.models, &wallet).await?;
            run.durable.commit(&trade.seller.model)?;
            let other = TradeModel::new("other".into(), Role::BuyerAsTaker, Network::Regtest);
            run.durable.add_setup(&other)?;
            let store = run.durable.store().expect("open");
            drop(run);
            store.execute_for_test(damage)?;
            {
                let mut wallet = wallet.lock().await?;
                wallet.reserve_utxos("other", &[coin])?;
                wallet.lock_utxo(stray)?;
            }

            let run = Run::new(dir.path(), &chain);
            if !damage.contains("outbox") && !damage.contains("status") {
                assert!(run.models.add_trade_model(TradeModel::new(
                    "unreadable".to_owned(),
                    Role::SellerAsMaker,
                    Network::Regtest,
                )));
            }
            run.durable.open(&run.models, &wallet).await?;
            let mut held = wallet.lock().await?.reserved_utxos();
            held.sort_by(|a, b| a.1.cmp(&b.1));
            let mut both = vec![(reserve.outpoint, trade_id), (coin, "other".to_owned())];
            both.sort_by(|a, b| a.1.cmp(&b.1));
            assert_eq!(held, both, "{damage}");
            let wallet = wallet.lock().await?;
            assert!(wallet.is_utxo_locked(reserve.outpoint), "{damage}");
            assert!(wallet.is_utxo_locked(stray), "{damage}");
        }
        Ok(())
    }

    /// A store with the seller's committed trade of a set-up trade, and the seller's wallet with
    /// the trade's deposit inputs unlocked, as a restore from seed words over the kept store
    /// leaves them. The Deposit Tx is in no block, so it still spends them.
    async fn store_with_lost_deposit_locks(
        dir: &Path,
        chain: &Arc<chain::mock::MockChain>,
    ) -> Result<(StoreWallet, Vec<OutPoint>)> {
        let mut trade = Trade::set_up(true)?;
        let run = Run::new(dir, chain);
        run.durable
            .open(&run.models, &StoreWallet::new(TestWallet::funded(9)))
            .await?;
        run.durable.commit(&trade.seller.model)?;
        let inputs = trade.seller.model.my_deposit_inputs()?;
        let wallet = StoreWallet::new(std::mem::replace(
            &mut trade.seller.wallet,
            TestWallet::funded(9),
        ));
        {
            let mut wallet = wallet.lock().await?;
            assert_ne!(inputs, Vec::<OutPoint>::new());
            for coin in &inputs {
                assert!(wallet.is_utxo_locked(*coin), "the setup locked {coin}");
                wallet.unlock_utxo(*coin)?;
            }
        }
        Ok((wallet, inputs))
    }

    #[tokio::test]
    async fn the_first_wallet_use_locks_again_the_deposit_inputs_of_a_live_trade() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let (wallet, inputs) = Box::pin(store_with_lost_deposit_locks(dir.path(), &chain)).await?;

        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        assert!(!run.durable.reconcile_pending());
        let wallet = wallet.lock().await?;
        for coin in &inputs {
            assert!(wallet.is_utxo_locked(*coin), "{coin} is locked again");
        }
        Ok(())
    }

    #[tokio::test]
    async fn the_deposit_inputs_of_a_trade_whose_lock_is_poisoned_are_locked_again() -> Result<()> {
        // A panic in a trade's handler poisons its lock. Its deposit inputs are set once and are
        // still the trade's: left unlocked, a payment could select one and fail the trade.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let (wallet, inputs) = Box::pin(store_with_lost_deposit_locks(dir.path(), &chain)).await?;
        let run = Run::new(dir.path(), &chain);
        run.durable.load(&run.models, &wallet).await?;
        let model = lock(&run.models)
            .values()
            .next()
            .map(Arc::clone)
            .expect("the reloaded trade");
        let poisoned = std::thread::spawn(move || {
            let _held = model.lock();
            panic!("a trade handler panics");
        })
        .join();
        assert!(poisoned.is_err());

        let mut guard = wallet.lock().await?;
        run.durable.reconcile(&run.models, &mut *guard);
        for coin in &inputs {
            assert!(guard.is_utxo_locked(*coin), "{coin} is locked again");
        }
        Ok(())
    }

    fn trade_coins(dir: Option<&Path>, network: Network) -> TradeCoins {
        let durable = match dir {
            Some(dir) => DurableTrades::in_dir(dir.to_path_buf(), Arc::default()),
            None => DurableTrades::default(),
        };
        TradeCoins {
            durable: Arc::new(durable),
            models: Arc::default(),
            network,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_payment_loads_the_store_and_runs_the_coin_steps_first() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let (wallet, inputs) = Box::pin(store_with_lost_deposit_locks(dir.path(), &chain)).await?;
        let gate = trade_coins(Some(dir.path()), Network::Regtest);
        assert_eq!(
            gate.settle(&mut *wallet.lock().await?),
            Err(PaymentHeld::NotReady),
            "not loaded"
        );

        gate.prepare(&wallet).await;
        assert!(gate.durable.reconcile_pending());
        let mut guard = wallet.lock().await?;
        assert_eq!(gate.settle(&mut *guard), Ok(()));

        assert!(!gate.durable.reconcile_pending());
        for coin in &inputs {
            assert!(guard.is_utxo_locked(*coin), "{coin} is locked again");
        }
        Ok(())
    }

    /// The coin steps of a payment wait for the disk on a runtime of one thread too, as the
    /// store's own writes do, rather than ask for a thread that runtime does not have.
    #[tokio::test]
    async fn a_payment_runs_the_coin_steps_on_a_runtime_of_one_thread() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let (wallet, inputs) = Box::pin(store_with_lost_deposit_locks(dir.path(), &chain)).await?;
        let gate = trade_coins(Some(dir.path()), Network::Regtest);
        gate.prepare(&wallet).await;
        let mut guard = wallet.lock().await?;
        assert_eq!(gate.settle(&mut *guard), Ok(()));
        for coin in &inputs {
            assert!(guard.is_utxo_locked(*coin), "{coin} is locked again");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_payment_on_a_recovering_wallet_leaves_the_coin_steps_pending() -> Result<()> {
        // A restore that still recovers refuses the payment itself, with its own reason, and
        // would only find the coins unlocked: the gate lets it through to that refusal and the
        // coin steps wait for a use after the recovery.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let (wallet, inputs) = Box::pin(store_with_lost_deposit_locks(dir.path(), &chain)).await?;
        let gate = trade_coins(Some(dir.path()), Network::Regtest);
        gate.prepare(&wallet).await;
        wallet.test_wallet().await.recovering = true;

        let guard = &mut *wallet.lock().await?;
        assert_eq!(gate.settle(guard), Ok(()));
        assert!(
            gate.durable.reconcile_pending(),
            "left to a use after the recovery"
        );
        for coin in &inputs {
            assert!(!guard.is_utxo_locked(*coin), "{coin} is not locked yet");
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_payment_waits_for_no_store_where_none_is_kept() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut mainnet = StoreWallet::new(TestWallet::funded(9));
        mainnet.network = Network::Bitcoin;
        for (gate, wallet) in [
            (
                trade_coins(None, Network::Regtest),
                StoreWallet::new(TestWallet::funded(9)),
            ),
            (trade_coins(Some(dir.path()), Network::Bitcoin), mainnet),
        ] {
            gate.prepare(&wallet).await;
            assert_eq!(gate.durable.store_state(gate.network), StoreState::NotKept);
            assert_eq!(gate.settle(&mut *wallet.lock().await?), Ok(()));
        }
        assert!(
            !dir.path().join(crate::trade_store::STORE_FILE).exists(),
            "no store is made"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_payment_is_refused_while_the_store_does_not_open() -> Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::write(
            dir.path().join(crate::trade_store::STORE_FILE),
            [0x55; 4096],
        )?;
        let wallet = StoreWallet::new(TestWallet::funded(9));
        let gate = trade_coins(Some(dir.path()), Network::Regtest);

        gate.prepare(&wallet).await;

        assert_eq!(
            gate.durable.store_state(Network::Regtest),
            StoreState::Loading { failed: true }
        );
        assert_eq!(
            gate.settle(&mut *wallet.lock().await?),
            Err(PaymentHeld::StoreFailure)
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_payment_after_a_failed_load_goes_through_once_the_store_opens() -> Result<()> {
        // The refusal of a store that did not open is retryable: the next payment loads again.
        let dir = tempfile::tempdir()?;
        let store = dir.path().join(crate::trade_store::STORE_FILE);
        std::fs::write(&store, [0x55; 4096])?;
        let wallet = StoreWallet::new(TestWallet::funded(9));
        let gate = trade_coins(Some(dir.path()), Network::Regtest);
        gate.prepare(&wallet).await;
        assert_eq!(
            gate.settle(&mut *wallet.lock().await?),
            Err(PaymentHeld::StoreFailure)
        );

        std::fs::remove_file(&store)?;
        gate.prepare(&wallet).await;

        assert_eq!(
            gate.durable.store_state(Network::Regtest),
            StoreState::Loaded
        );
        assert_eq!(gate.settle(&mut *wallet.lock().await?), Ok(()));
        Ok(())
    }

    #[tokio::test]
    async fn the_coin_steps_wait_until_a_restore_has_found_its_coins() -> Result<()> {
        // A restore that still recovers does not know the coins it will find, and refuses to lock
        // them: a lock taken then would be lost, and the coin selectable once found.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let (wallet, inputs) = Box::pin(store_with_lost_deposit_locks(dir.path(), &chain)).await?;
        wallet.test_wallet().await.recovering = true;

        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        assert!(
            run.durable.reconcile_pending(),
            "left to a use after the recovery"
        );

        wallet.test_wallet().await.recovering = false;
        let mut guard = wallet.lock().await?;
        run.durable.reconcile(&run.models, &mut *guard);
        assert!(!run.durable.reconcile_pending());
        for coin in &inputs {
            assert!(guard.is_utxo_locked(*coin), "{coin} is locked again");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_restore_that_holds_no_trade_key_is_logged_with_its_live_trades() -> Result<()> {
        // The seed words carry no reservation of a trade's key or addresses, so a new address
        // or trade key can take an index a live trade uses. Nothing reserves them again yet, so
        // the run says so.
        use crate::protocol::trade_tests::CapturedLog;

        let log = CapturedLog::global();
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let (wallet, _) = Box::pin(store_with_lost_deposit_locks(dir.path(), &chain)).await?;
        wallet.test_wallet().await.holds_no_trade_key = true;

        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;

        let id = lock(&run.models)
            .keys()
            .next()
            .cloned()
            .expect("the reloaded trade");
        let fields = format!("trade_ids=[{id:?}]\nlevel=ERROR\n");
        let logged = log.contents().split("message=").any(|event| {
            event.starts_with("The wallet holds no trade key while trades are live")
                && event.contains(&fields)
        });
        assert!(logged, "{fields}");
        Ok(())
    }

    #[tokio::test]
    async fn a_deposit_input_unknown_while_its_deposit_is_in_no_block_is_warned_of() -> Result<()> {
        // A wallet that does not know an input of a Deposit Tx in no block cannot lock it, and a
        // payment may then replace the Deposit Tx: the log says so above debug.
        use crate::protocol::trade_tests::CapturedLog;

        let log = CapturedLog::global();
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let (_, inputs) = Box::pin(store_with_lost_deposit_locks(dir.path(), &chain)).await?;
        let run = Run::new(dir.path(), &chain);
        let mut test_wallet = TestWallet::funded(9);
        test_wallet.refuses_unknown_coins = true;
        let wallet = StoreWallet::new(test_wallet);
        run.durable.load(&run.models, &wallet).await?;
        run.engine.sync(&NoKeys).await?;
        let id = lock(&run.models)
            .keys()
            .next()
            .cloned()
            .expect("the reloaded trade");
        assert!(deposit_may_still_confirm(Some(&run.engine), &id));

        let mut guard = wallet.lock().await?;
        run.durable.reconcile(&run.models, &mut *guard);

        let contents = log.contents();
        for coin in &inputs {
            assert!(!guard.is_utxo_locked(*coin));
            let fields = format!("trade_id={id:?}\ncoin={coin}\nlevel=WARN\n");
            let warned = contents.split("message=").any(|event| {
                event.starts_with("A deposit input of a trade is no coin of the wallet while")
                    && event.contains(&fields)
            });
            assert!(warned, "{fields}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_deposit_counts_as_in_no_block_only_once_the_engine_shows_it() -> Result<()> {
        // A confirmed deposit spent its inputs, and a trade with no status yet may be one whose
        // inputs a confirmed deposit spent: neither is warned of at every restart.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let mut trade = Trade::set_up(true)?;
        let deposit = crate::protocol::trade_tests::deposit_of(&trade)?;
        let id = trade.seller.model.trade_id().to_owned();
        let run = Run::new(dir.path(), &chain);
        run.durable
            .open(&run.models, &StoreWallet::new(TestWallet::funded(9)))
            .await?;
        run.durable.commit(&trade.seller.model)?;
        drop(run);
        let run = Run::new(dir.path(), &chain);
        let wallet = StoreWallet::new(std::mem::replace(
            &mut trade.seller.wallet,
            TestWallet::funded(9),
        ));
        run.durable.load(&run.models, &wallet).await?;
        assert!(!deposit_may_still_confirm(None, &id), "no engine");
        assert!(!deposit_may_still_confirm(
            Some(&run.engine),
            "another trade"
        ));
        assert!(
            !deposit_may_still_confirm(Some(&run.engine), &id),
            "no status yet"
        );
        run.engine.sync(&NoKeys).await?;
        assert!(deposit_may_still_confirm(Some(&run.engine), &id));
        chain.mine_with(vec![deposit]);
        run.engine.sync(&NoKeys).await?;
        assert!(
            !deposit_may_still_confirm(Some(&run.engine), &id),
            "in a block"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_deposit_whose_input_a_mined_conflict_spent_is_not_warned_of() -> Result<()> {
        // A reclaimed trade stays in no block for good, but its inputs are spent: the wallet
        // does not know them, rightly, and nothing can select them.
        use bdk_wallet::bitcoin::{ScriptBuf, TxIn, TxOut, absolute, transaction};

        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let (_, inputs) = Box::pin(store_with_lost_deposit_locks(dir.path(), &chain)).await?;
        let run = Run::new(dir.path(), &chain);
        run.durable
            .load(&run.models, &StoreWallet::new(TestWallet::funded(9)))
            .await?;
        let id = lock(&run.models)
            .keys()
            .next()
            .cloned()
            .expect("the reloaded trade");
        let conflict = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: inputs[0],
                ..TxIn::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        chain.mine_with(vec![conflict]);
        run.engine.sync(&NoKeys).await?;
        let status = run
            .engine
            .subscribe(&id)
            .borrow()
            .clone()
            .expect("a status");
        assert_eq!(status.deposit.block_height, None);
        assert!(!deposit_may_still_confirm(Some(&run.engine), &id));
        Ok(())
    }

    #[test]
    fn a_wallet_without_trade_keys_exposes_only_the_live_trades() -> Result<()> {
        // A closed trade needs no index any more, and a wallet that holds its trade keys
        // exposes none.
        let live = Trade::set_up(true)?.seller.model;
        let live_id = live.trade_id().to_owned();
        let mut closing = Trade::set_up(false)?;
        closing.release_swap_partial_signature()?;
        let seller = &mut closing.seller.model;
        seller.compute_signed_swap_tx()?;
        seller.set_seller_ready_to_release()?;
        let share = *seller.my_private_key_share_for_peer_output()?;
        Trade::close_with(&mut closing.buyer, share)?;
        assert!(closing.buyer.model.is_closed());
        let models = TradeModelMemoryStore::default();
        assert!(models.add_trade_model(live));
        assert!(models.add_trade_model(closing.buyer.model));

        let mut wallet = TestWallet::funded(9);
        assert_eq!(
            trades_without_their_key(&models, &wallet),
            Vec::<String>::new()
        );
        wallet.holds_no_trade_key = true;
        assert_eq!(trades_without_their_key(&models, &wallet), vec![live_id]);
        Ok(())
    }

    /// A kept store with a live seller whose Redirect reserve is held, and the seller's wallet
    /// with that hold and its lock lost, as after a restore from seed words. The reserve is an
    /// output of the Deposit Tx, a coin once the wallet sees it in a block.
    async fn store_with_lost_reserve_hold(
        dir: &Path,
        chain: &Arc<chain::mock::MockChain>,
    ) -> Result<(TestWallet, OutPoint, String)> {
        let mut trade = Trade::set_up_with_reserves(true, 1)?;
        let trade_id = trade.seller.model.trade_id().to_owned();
        let reserve = trade.seller.model.redirect_reserve()?.expect("a reserve");
        assert!(trade.seller.model.redirect_reserve_held());
        let run = Run::new(dir, chain);
        run.durable
            .open(&run.models, &StoreWallet::new(TestWallet::funded(9)))
            .await?;
        run.durable.commit(&trade.seller.model)?;
        drop(run);
        let deposit = crate::protocol::trade_tests::deposit_of(&trade)?;
        let mut test_wallet = std::mem::replace(&mut trade.seller.wallet, TestWallet::funded(9));
        test_wallet.learn_confirmed(&deposit)?;
        assert_eq!(
            test_wallet.release_utxos(&trade_id)?,
            vec![reserve.outpoint]
        );
        assert!(!test_wallet.is_utxo_locked(reserve.outpoint));
        Ok((test_wallet, reserve.outpoint, trade_id))
    }

    #[tokio::test]
    async fn a_held_reserve_whose_hold_is_not_taken_again_keeps_its_lock() -> Result<()> {
        // The hold of a live trade's Redirect reserve is lost and the wallet refuses to take it
        // again: the coin is still the trade's, so the stray sweep keeps its lock.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let (mut test_wallet, reserve, _) =
            Box::pin(store_with_lost_reserve_hold(dir.path(), &chain)).await?;
        test_wallet.lock_utxo(reserve)?;
        assert!(test_wallet.list_locked_utxos().contains(&reserve));
        test_wallet.refuses_holds = true;
        let wallet = StoreWallet::new(test_wallet);

        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;

        assert!(!run.durable.reconcile_pending());
        assert!(wallet.lock().await?.is_utxo_locked(reserve));
        Ok(())
    }

    #[tokio::test]
    async fn a_reserve_whose_hold_is_refused_after_a_restore_is_locked() -> Result<()> {
        // A restore lost the hold and its lock; the wallet refuses the hold again. The Redirect
        // child spends its reserve by outpoint, so a lock alone keeps it from a payment.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let (mut test_wallet, reserve, _) =
            Box::pin(store_with_lost_reserve_hold(dir.path(), &chain)).await?;
        test_wallet.refuses_holds = true;
        let wallet = StoreWallet::new(test_wallet);

        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;

        assert!(!run.durable.reconcile_pending());
        assert!(wallet.lock().await?.is_utxo_locked(reserve));
        Ok(())
    }

    #[tokio::test]
    async fn the_reserve_of_a_trade_whose_lock_is_poisoned_is_held_again() -> Result<()> {
        // A panic in a trade's handler poisons its lock. Its reserve is set once and still the
        // trade's: left free, a payment could select it.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let (test_wallet, reserve, trade_id) =
            Box::pin(store_with_lost_reserve_hold(dir.path(), &chain)).await?;
        let wallet = StoreWallet::new(test_wallet);
        let run = Run::new(dir.path(), &chain);
        run.durable.load(&run.models, &wallet).await?;
        let model = lock(&run.models)
            .values()
            .next()
            .map(Arc::clone)
            .expect("the reloaded trade");
        let poisoned = std::thread::spawn(move || {
            let _held = model.lock();
            panic!("a trade handler panics");
        })
        .join();
        assert!(poisoned.is_err());

        let mut guard = wallet.lock().await?;
        run.durable.reconcile(&run.models, &mut *guard);
        assert_eq!(guard.reserved_utxos(), vec![(reserve, trade_id)]);
        assert!(guard.is_utxo_locked(reserve));
        Ok(())
    }

    #[tokio::test]
    async fn a_coin_of_an_aborted_setup_that_another_trade_holds_is_not_released() -> Result<()> {
        // A setup took the reserve of a live trade while the wallet had lost the hold. The hold is
        // taken again at the open, and the coin is none of the setup's to wait for.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let trade = Trade::set_up_with_reserves(true, 1)?;
        let seller = &trade.seller.model;
        let reserve = seller.redirect_reserve()?.expect("a reserve").outpoint;
        let mut test_wallet = TestWallet::funded(0);
        let own = test_wallet.add_confirmed_coin(Amount::from_sat(30_000))?;
        let wallet = StoreWallet::new(test_wallet);
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        run.durable.commit(seller)?;
        let setup = TradeModel::new("setup".into(), Role::BuyerAsTaker, Network::Regtest);
        run.durable.add_setup(&setup)?;
        let store = run.durable.store().expect("open");
        assert!(store.write_setup_record("setup", &setup_record(&[reserve, own]))?);
        drop(run);
        {
            let mut wallet = wallet.lock().await?;
            wallet.lock_utxo(reserve)?;
            wallet.lock_utxo(own)?;
        }

        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        let held = [(reserve, seller.trade_id().to_owned())];
        let wallet = wallet.lock().await?;
        assert_eq!(wallet.reserved_utxos(), held);
        assert!(wallet.is_utxo_locked(reserve));
        assert!(!wallet.is_utxo_locked(own));
        assert_eq!(run.durable.release_pending("setup"), None);
        Ok(())
    }

    #[tokio::test]
    async fn a_trade_whose_locks_miss_the_margins_of_this_binary_is_served_degraded() -> Result<()>
    {
        // Carry-over (a), ADR-0004 D3: the record keeps its own lock bounds but not the margins
        // of the running binary's policy (a claim lock of 3 blocks on regtest, which needs 4),
        // so it loads, is watched, and is degraded; a trade within the margins is not.
        use protocol::timelocks::{NetworkProfile, TimelockParams, TimingPolicy};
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
        let chain = Arc::new(chain::mock::MockChain::new());
        let trade = Trade::set_up_with_profile(true, short)?;
        let healthy = Trade::set_up(false)?;
        let wallet = StoreWallet::new(TestWallet::funded(0));
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        run.durable.commit(&trade.seller.model)?;
        run.durable.commit(&healthy.seller.model)?;
        drop(run);

        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        let id = trade.seller.model.trade_id();
        assert!(run.models.get_trade_model(id).is_some(), "loaded");
        assert!(run.engine.is_tracking(id), "watched");
        assert!(run.durable.is_degraded(id));
        assert!(!run.durable.is_degraded(healthy.seller.model.trade_id()));
        Ok(())
    }

    /// How long a test lets a load run: one that waits for a held wallet never ends.
    const LOAD_LIMIT: Duration = Duration::from_secs(5);

    /// [`DurableTrades::load`] of `run`, failed if it does not end within [`LOAD_LIMIT`].
    async fn load_within(run: &Run, wallet: &StoreWallet) -> Result<()> {
        tokio::time::timeout(LOAD_LIMIT, run.durable.load(&run.models, wallet))
            .await
            .map_err(|_| anyhow::anyhow!("the load waits for the wallet"))??;
        Ok(())
    }

    /// Locks a new coin of `wallet` that no trade or queued tx spends, as an aborted setup leaves
    /// its coins.
    async fn stray_lock(wallet: &StoreWallet) -> Result<OutPoint> {
        let mut test_wallet = wallet.test_wallet().await;
        let coin = test_wallet.add_confirmed_coin(Amount::from_sat(20_000))?;
        test_wallet.lock_utxo(coin)?;
        Ok(coin)
    }

    #[tokio::test]
    async fn a_load_with_the_wallet_held_watches_the_trades_and_leaves_the_coins_to_the_first_wallet_use()
    -> Result<()> {
        // After a restart the stored trades are served, watched and their outbox entries queued
        // while a sync holds the wallet; no coin is touched before a use of the wallet.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let trade = Trade::set_up(true)?;
        let seller_id = trade.seller.model.trade_id().to_owned();
        let wallet = StoreWallet::new(TestWallet::funded(0));
        let deposit = trade
            .buyer
            .model
            .signed_deposit_tx_with(trade.seller.model.deposit_psbt()?.clone())?;
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        run.durable.commit(&trade.seller.model)?;
        run.engine.enqueue(&OutboxEntry {
            trade_id: seller_id.clone(),
            submission: Submission::Single(deposit.clone()),
            parent_fee_rate: None,
            package_fee: None,
        })?;
        drop(run);
        let stray = stray_lock(&wallet).await?;

        let run = Run::new(dir.path(), &chain);
        let held = wallet.test_wallet().await;
        load_within(&run, &wallet).await?;
        assert!(held.is_utxo_locked(stray), "no coin step ran");
        drop(held);
        assert!(run.durable.store().is_some());
        assert!(run.models.get_trade_model(&seller_id).is_some());
        assert!(run.engine.is_tracking(&seller_id));
        assert!(run.engine.is_queued(deposit.compute_txid()));
        assert!(run.durable.reconcile_pending());
        Ok(())
    }

    #[tokio::test]
    async fn a_load_with_the_wallet_held_quarantines_a_malformed_row_and_releases_coins_only_at_the_first_wallet_use()
    -> Result<()> {
        // Every other trade is loaded and watched while the wallet is held. The coins of the
        // setup that the load aborts are released at the first use of the wallet; those an
        // aborted row still lists are held back, as a row did not load, and so is every other
        // lock.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let (wallet, setup_id, setup_coins) = Box::pin(store_with_a_setup(dir.path())).await?;
        let leftover = stray_lock(&wallet).await?;
        let other = stray_lock(&wallet).await?;
        let live = Trade::set_up_with_coins(false, 2)?.seller.model;
        let aborted = TradeModel::new("aborted".to_owned(), Role::SellerAsMaker, Network::Regtest);
        let store = TradeStore::open(dir.path(), &[7; 32])?;
        assert!(store.write_setup_record(&setup_id, &setup_record(&setup_coins))?);
        store.commit(
            &row(&live, 1, None, RowStatus::Live, &live.encode_record()),
            None,
        )?;
        let leftovers = setup_record(&[leftover]);
        store.commit(
            &row(&aborted, 0, None, RowStatus::Aborted, &leftovers),
            None,
        )?;
        store.commit(
            &TradeRow {
                trade_id: "damaged",
                role: "SellerAsMaker",
                network: "regtest",
                state: "Deposit",
                error_state: None,
                state_seq: 1,
                status: RowStatus::Live,
                record: b"not a record",
            },
            None,
        )?;
        drop(store);
        let locked = wallet.lock().await?.list_locked_utxos();

        let run = Run::new(dir.path(), &chain);
        let held = wallet.test_wallet().await;
        load_within(&run, &wallet).await?;
        drop(held);
        let live_id = live.trade_id();
        assert!(run.models.get_trade_model(live_id).is_some() && run.engine.is_tracking(live_id));
        let found = |id: &str| run.durable.unavailable_kind(id);
        assert_eq!(found("damaged"), Some(Unavailable::Unloadable));
        assert_eq!(found(&setup_id), Some(Unavailable::Aborted));
        assert_eq!(run.durable.held_back("aborted"), vec![leftover]);
        assert!(run.durable.reconcile_pending());
        let unchanged = wallet.test_wallet().await.list_locked_utxos();
        assert_eq!(
            unchanged, locked,
            "nothing released before a use of the wallet"
        );

        let mut first_use = wallet.lock().await?;
        run.durable.reconcile(&run.models, &mut *first_use);
        let now_locked: BTreeSet<_> = first_use.list_locked_utxos().into_iter().collect();
        drop(first_use);
        let kept = locked.iter().filter(|coin| !setup_coins.contains(coin));
        assert_eq!(now_locked, kept.copied().collect());
        assert!(now_locked.contains(&leftover) && now_locked.contains(&other));
        assert!(!run.durable.has_pending_releases());
        Ok(())
    }

    #[tokio::test]
    async fn a_load_cut_off_behind_another_load_loads_each_trade_once_and_reconciles_once()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let trade = Trade::set_up(true)?;
        let id = trade.seller.model.trade_id().to_owned();
        let wallet = StoreWallet::new(TestWallet::funded(0));
        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        run.durable.commit(&trade.seller.model)?;
        drop(run);

        let run = Run::new(dir.path(), &chain);
        let other_load = run.durable.opening.lock().await;
        let wait = Duration::from_millis(50);
        let cut = tokio::time::timeout(wait, run.durable.load(&run.models, &wallet)).await;
        assert!(cut.is_err(), "it waits for the other load");
        drop(other_load);
        load_within(&run, &wallet).await?;
        let loaded = run.models.get_trade_model(&id).expect("loaded");
        load_within(&run, &wallet).await?;
        let again = run.models.get_trade_model(&id).expect("loaded");
        assert!(Arc::ptr_eq(&loaded, &again), "loaded once");
        assert_eq!(lock(&run.models).len(), 1);
        assert!(run.durable.reconcile_pending());
        let stray = stray_lock(&wallet).await?;
        let mut guard = wallet.lock().await?;
        run.durable.reconcile(&run.models, &mut *guard);
        assert!(
            !guard.is_utxo_locked(stray),
            "released by the reconciliation"
        );
        guard.lock_utxo(stray)?;
        run.durable.reconcile(&run.models, &mut *guard);
        assert!(guard.is_utxo_locked(stray), "it runs once");
        assert!(!run.durable.reconcile_pending());
        Ok(())
    }

    #[tokio::test]
    async fn a_load_before_the_wallet_opens_leaves_nothing_to_reconcile() -> Result<()> {
        // STORE_LOCKED: nothing is loaded, so no use of the wallet has anything of the store to do.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let wallet = StoreWallet::new(TestWallet::funded(0));
        wallet.open.store(false, Ordering::SeqCst);
        let run = Run::new(dir.path(), &chain);
        let locked = run.durable.load(&run.models, &wallet).await;
        assert_eq!(reason(&locked), Some(Reason::StoreLocked));
        assert!(!run.durable.reconcile_pending());
        wallet.open.store(true, Ordering::SeqCst);
        load_within(&run, &wallet).await?;
        assert!(run.durable.reconcile_pending());
        Ok(())
    }

    #[tokio::test]
    async fn a_restart_keeps_the_hold_of_a_released_reserve_that_a_queued_tx_spends() -> Result<()>
    {
        // A release stored while a queued tx spends the reserve, as a misfiled or restored entry
        // leaves it: the hold and the lock stay, so no payment takes the coin from under the tx.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let mut trade = Trade::set_up_with_reserves(true, 1)?;
        let model = &mut trade.buyer.model;
        let id = model.trade_id().to_owned();
        let reserve = model.redirect_reserve()?.expect("a reserve").outpoint;
        assert!(model.release_redirect_reserve());
        let wallet = StoreWallet::new(std::mem::replace(
            &mut trade.buyer.wallet,
            TestWallet::funded(9),
        ));
        let hold = vec![(reserve, id.clone())];
        assert_eq!(wallet.test_wallet().await.reserved_utxos(), hold);
        let spend = Transaction {
            version: bdk_wallet::bitcoin::transaction::Version::TWO,
            lock_time: bdk_wallet::bitcoin::absolute::LockTime::ZERO,
            input: vec![bdk_wallet::bitcoin::TxIn {
                previous_output: reserve,
                ..Default::default()
            }],
            output: vec![],
        };
        let run = Run::new(dir.path(), &chain);
        run.durable
            .open(&run.models, &StoreWallet::new(TestWallet::funded(9)))
            .await?;
        run.durable.commit(&trade.buyer.model)?;
        run.engine.enqueue(&OutboxEntry {
            trade_id: id.clone(),
            submission: Submission::Single(spend),
            parent_fee_rate: None,
            package_fee: None,
        })?;
        drop(run);

        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        let wallet = wallet.test_wallet().await;
        assert_eq!(wallet.reserved_utxos(), hold, "the hold stays");
        assert!(wallet.is_utxo_locked(reserve), "and the coin's lock");
        Ok(())
    }

    #[tokio::test]
    async fn a_restart_that_lost_the_hold_of_a_reserve_it_cannot_read_releases_no_lock()
    -> Result<()> {
        // A live trade's reserve record is unreadable and the wallet lost the hold of the reserve,
        // as a crash or a restore loses it, with its lock kept: the coin of the hold cannot be
        // told from a stray lock, so the sweep releases nothing (fail closed).
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let mut trade = Trade::set_up_with_reserves(true, 1)?;
        let model = &mut trade.buyer.model;
        let id = model.trade_id().to_owned();
        let reserve = model.redirect_reserve()?.expect("a reserve").outpoint;
        let deposit = model.deposit_psbt()?.unsigned_tx.clone();
        model.mismatch_buyers_redirect_reserve_for_test();
        assert!(model.redirect_reserve().is_err(), "unreadable");
        let mut test_wallet = std::mem::replace(&mut trade.buyer.wallet, TestWallet::funded(9));
        test_wallet.learn_confirmed(&deposit)?;
        assert_eq!(test_wallet.release_utxos(&id)?, vec![reserve]);
        test_wallet.lock_utxo(reserve)?;
        assert!(test_wallet.list_locked_utxos().contains(&reserve));
        let unowned = test_wallet.add_confirmed_coin(Amount::from_sat(30_000))?;
        test_wallet.lock_utxo(unowned)?;
        let wallet = StoreWallet::new(test_wallet);
        let run = Run::new(dir.path(), &chain);
        run.durable
            .open(&run.models, &StoreWallet::new(TestWallet::funded(9)))
            .await?;
        run.durable.commit(&trade.buyer.model)?;
        drop(run);

        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        let wallet = wallet.test_wallet().await;
        assert!(wallet.is_utxo_locked(reserve), "the reserve keeps its lock");
        assert!(wallet.is_utxo_locked(unowned), "no stray lock is released");
        Ok(())
    }

    #[tokio::test]
    async fn a_released_trade_whose_reserve_cannot_be_read_keeps_stray_locks() -> Result<()> {
        // The hold ended with the trade's release, and the record no longer tells its reserve:
        // the trade counts as holding, its hold cannot be found, so the sweep releases nothing.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let mut trade = Trade::set_up_with_reserves(true, 1)?;
        let model = &mut trade.buyer.model;
        let id = model.trade_id().to_owned();
        assert!(model.release_redirect_reserve());
        model.mismatch_buyers_redirect_reserve_for_test();
        assert!(model.redirect_reserve().is_err(), "unreadable");
        let mut test_wallet = std::mem::replace(&mut trade.buyer.wallet, TestWallet::funded(9));
        test_wallet.release_utxos(&id)?;
        assert_eq!(test_wallet.reserved_utxos(), vec![]);
        let unowned = test_wallet.add_confirmed_coin(Amount::from_sat(30_000))?;
        test_wallet.lock_utxo(unowned)?;
        let wallet = StoreWallet::new(test_wallet);
        let run = Run::new(dir.path(), &chain);
        run.durable
            .open(&run.models, &StoreWallet::new(TestWallet::funded(9)))
            .await?;
        run.durable.commit(&trade.buyer.model)?;
        drop(run);

        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        assert!(!run.durable.reconcile_pending());
        assert!(
            wallet.test_wallet().await.is_utxo_locked(unowned),
            "no stray lock is released"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_restart_keeps_the_hold_of_a_released_trade_whose_reserve_cannot_be_read()
    -> Result<()> {
        // A release stored for a trade whose reserve output no longer matches its Deposit Tx, as a
        // corrupt record leaves it: the coin of the hold cannot be told, so the hold and the lock
        // stay (fail closed), while the sweep still ends a lock that no trade owns.
        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let mut trade = Trade::set_up_with_reserves(true, 1)?;
        let model = &mut trade.buyer.model;
        let id = model.trade_id().to_owned();
        let reserve = model.redirect_reserve()?.expect("a reserve").outpoint;
        assert!(model.release_redirect_reserve());
        model.mismatch_buyers_redirect_reserve_for_test();
        assert!(model.redirect_reserve().is_err(), "unreadable");
        let mut test_wallet = std::mem::replace(&mut trade.buyer.wallet, TestWallet::funded(9));
        let unowned = test_wallet.add_confirmed_coin(Amount::from_sat(30_000))?;
        test_wallet.lock_utxo(unowned)?;
        let wallet = StoreWallet::new(test_wallet);
        let hold = vec![(reserve, id)];
        assert_eq!(wallet.test_wallet().await.reserved_utxos(), hold);
        let run = Run::new(dir.path(), &chain);
        run.durable
            .open(&run.models, &StoreWallet::new(TestWallet::funded(9)))
            .await?;
        run.durable.commit(&trade.buyer.model)?;
        drop(run);

        let run = Run::new(dir.path(), &chain);
        run.durable.open(&run.models, &wallet).await?;
        let wallet = wallet.test_wallet().await;
        assert!(!wallet.is_utxo_locked(unowned), "the stray sweep ran");
        assert_eq!(wallet.reserved_utxos(), hold, "the hold stays");
        assert!(wallet.is_utxo_locked(reserve), "and the coin's lock");
        Ok(())
    }

    /// The `STORE_FAILURE` of a load that a store which does not sync refuses, if it is one.
    fn refused_unsynced(load: Result<(), Status>) -> bool {
        load.err()
            .and_then(|e| error::detail(&e))
            .is_some_and(|detail| detail.reason() == Reason::StoreFailure)
    }

    /// While the store does not sync, the chain driver's tick retries the sync, at most once per
    /// interval; a client call answers at once without touching the disk, so the driver's own
    /// writes never wait behind a sync that a client started.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_store_that_does_not_sync_is_retried_by_the_driver_once_per_interval() -> Result<()> {
        use crate::trade_store::FailingDirSync;

        let dir = tempfile::tempdir()?;
        let chain = Arc::new(chain::mock::MockChain::new());
        let wallet = StoreWallet::new(TestWallet::funded(0));
        Run::new(dir.path(), &chain)
            .durable
            .load(&TradeModelMemoryStore::default(), &wallet)
            .await?;
        let fault = FailingDirSync::new(dir.path())?;
        let run = Run::new(dir.path(), &chain);
        let (durable, models) = (&run.durable, &run.models);
        let call = || durable.load(models, &wallet);
        let tick = || durable.load_by_driver(models, &wallet);
        assert!(refused_unsynced(call().await));
        assert!(durable.store().is_some(), "loaded");
        assert_eq!(durable.store_syncs(), 1);
        for _ in 0..3 {
            assert!(refused_unsynced(call().await));
            assert!(refused_unsynced(tick().await));
        }
        assert_eq!(durable.store_syncs(), 1, "none within the interval");
        durable.pass_store_retry_interval();
        assert!(refused_unsynced(call().await));
        assert_eq!(durable.store_syncs(), 1, "none by a client call");
        assert!(refused_unsynced(tick().await));
        assert!(refused_unsynced(tick().await));
        assert_eq!(durable.store_syncs(), 2, "one per interval");

        drop(fault);
        assert!(refused_unsynced(call().await));
        assert!(refused_unsynced(tick().await));
        durable.pass_store_retry_interval();
        tick().await?;
        call().await?;
        assert_eq!(durable.store_syncs(), 3);
        Ok(())
    }

    /// Without a chain engine, and so without a driver, the calls retry the sync themselves, one
    /// per interval.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn without_a_chain_engine_the_calls_retry_the_sync_once_per_interval() -> Result<()> {
        use crate::trade_store::FailingDirSync;

        let dir = tempfile::tempdir()?;
        let wallet = StoreWallet::new(TestWallet::funded(0));
        let models = TradeModelMemoryStore::default();
        let in_dir = || DurableTrades::in_dir(dir.path().to_path_buf(), Arc::default());
        in_dir().load(&models, &wallet).await?;
        let fault = FailingDirSync::new(dir.path())?;
        let durable = in_dir();
        for _ in 0..3 {
            assert!(refused_unsynced(durable.load(&models, &wallet).await));
        }
        assert_eq!(durable.store_syncs(), 1);
        durable.pass_store_retry_interval();
        for _ in 0..3 {
            assert!(refused_unsynced(durable.load(&models, &wallet).await));
        }
        assert_eq!(durable.store_syncs(), 2);
        drop(fault);
        durable.pass_store_retry_interval();
        durable.load(&models, &wallet).await?;
        assert_eq!(durable.store_syncs(), 3);
        Ok(())
    }

    #[test]
    fn one_store_retry_runs_at_a_time() {
        let pace = RetryPace::default();
        let turn = pace.turn().expect("the first");
        *lock(&pace.skew) += STORE_RETRY_INTERVAL;
        assert!(pace.turn().is_none(), "while one runs");
        drop(turn);
        assert!(pace.turn().is_some(), "an interval after its start");
        assert!(pace.turn().is_none(), "within the interval");
    }
}
