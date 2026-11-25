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
//! unlocked. At open the coins of a row that was still a setup are released (they stayed locked
//! since the setup took them, so no other trade can hold them), and those an aborted row still
//! lists only when every record and outbox entry loaded, as a coin released before may since be
//! another trade's.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use bdk_wallet::bitcoin::{OutPoint, consensus};
use chain::observe::Submission;
use prost::Message as _;
use protocol::chain_watch::FINAL_DEPTH;
use protocol::state::{TradeErrorState, TradeState};
use tonic::Status;
use tracing::{debug, error, info, warn};
use wallet::protocol_wallet_api::ProtocolWalletApi;
use zeroize::Zeroizing;

use crate::bmp_wallet_service::WalletNotOpen;
use crate::chain_engine::{ChainEngine, Outbox as _, OutboxEntry};
use crate::error::{self, DaemonError, Reason};
use crate::pb::trade_store as pb;
use crate::protocol::{TradeModel, TradeModelMemoryStore, TradeModelStore as _};
use crate::trade_store::{
    RowStatus, StoreError, StoreOutbox, StoredTrade, TradeRow, TradeStore, blocking,
};
use crate::trade_wallet::TradeWallet;

const STORE_LOCKED: &str = "the trade store is locked: open the wallet first";
const STORE_FAILURE: &str = "trade store failure";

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
    /// undecodable", for a record that does not load (ADR-0009 D3, ADR-0004 D3).
    fn status(self) -> Status {
        match self {
            Self::Aborted => error::status(
                Reason::SetupAborted,
                "the trade setup was aborted; start a new trade",
            ),
            Self::Unloadable => DaemonError::new(
                Reason::TradeQuarantined,
                "the trade's stored record cannot be loaded",
            )
            .with_cause("record undecodable")
            .into(),
        }
    }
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

/// What a reload found besides the served trades.
#[derive(Default)]
struct Reloaded {
    /// Whether every live record loaded.
    all_loaded: bool,
    /// The coins still listed by rows that an earlier run aborted.
    leftovers: Vec<(String, Vec<OutPoint>)>,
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
    committed: Mutex<BTreeMap<String, Committed>>,
    /// Stored trades that are not served, with the reason.
    // TODO(RP-03): never pruned, like the aborted rows (ADR-0004 D10): one entry per setup that a
    // taker starts, so a cheap cycle of aborted setups grows it for the life of the process.
    unavailable: Mutex<BTreeMap<String, Unavailable>>,
    /// The last reason the store did not open, logged once rather than at every try.
    open_failure: Mutex<Option<String>>,
    /// Served trades that a reload left without a part of their defence: one whose chain watch
    /// could not be set up, or whose stored outbox entry does not load and is not sent.
    degraded: Mutex<BTreeSet<String>>,
    /// Trades whose stored row was not the known one at the last read of their status, each logged
    /// once rather than at every read.
    in_doubt: Mutex<BTreeSet<String>>,
    /// Aborted setups whose release is not complete, with the coins still locked; an empty list
    /// is one whose row could not be emptied yet (D5).
    releases: Mutex<BTreeMap<String, Vec<OutPoint>>>,
    /// Coins that aborted rows of an earlier run still list, held back by the release rule as a
    /// record or outbox entry did not load: reported as pending, released by no call of this run.
    held_back: Mutex<BTreeMap<String, Vec<OutPoint>>>,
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

    /// Opens the store and reloads its trades into `models`, once. `UNAVAILABLE` until the
    /// wallet is open (`StoreLocked` of D2); a store that cannot be opened is `INTERNAL`.
    pub(crate) async fn open(
        &self,
        models: &TradeModelMemoryStore,
        wallet: &dyn TradeWallet,
    ) -> Result<(), Status> {
        let Some(dir) = &self.dir else {
            return Ok(());
        };
        // Where trades are refused, nothing is created in the operator's directory.
        if self.store().is_some() || !crate::server::trades_allowed_on(wallet.network()) {
            return Ok(());
        }
        let _opening = self.opening.lock().await;
        if self.store().is_some() {
            return Ok(());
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
        let reloaded = blocking(|| self.reload(&store, models, wallet)).map_err(fail)?;
        let mut queued = vec![];
        let mut all_entries_loaded = true;
        if let Some(outbox) = &self.outbox {
            let restored = blocking(|| outbox.attach(Arc::clone(&store))).map_err(fail)?;
            if let Some(engine) = self.engine.get() {
                engine.restore(&restored.entries);
            }
            info!(
                entries = restored.entries.len(),
                damaged = restored.damaged.len(),
                "Outbox entries restored."
            );
            all_entries_loaded = restored.damaged.is_empty();
            lock(&self.degraded).extend(restored.damaged);
            queued = restored.entries;
        }
        lock_queued_child_coins(&queued, wallet).await;
        let all_loaded = reloaded.all_loaded && all_entries_loaded;
        let leftovers = if all_loaded {
            reloaded.leftovers
        } else {
            let coins: usize = reloaded.leftovers.iter().map(|(_, c)| c.len()).sum();
            if coins > 0 {
                warn!(
                    coins,
                    "Coins that aborted setups still list stay locked until a restart at which \
                     every record and outbox entry loads: one may since be another trade's."
                );
            }
            lock(&self.held_back).extend(reloaded.leftovers);
            vec![]
        };
        self.release_at_open(&store, models, wallet, leftovers)
            .await;
        if all_loaded {
            release_stray_coin_locks(models, &queued, wallet).await;
        }
        *lock(&self.store) = Some(store);
        *lock(&self.open_failure) = None;
        Ok(())
    }

    /// Logs why the store did not open: at `error` the first time, and at `debug` while the same
    /// reason repeats at each later call or driver tick. Returns whether it logged at `error`.
    fn open_failed(&self, reason: &str) -> bool {
        let mut last = lock(&self.open_failure);
        if last.as_deref() == Some(reason) {
            debug!(reason, "The trade store still does not open.");
            false
        } else {
            error!(reason, "The trade store does not open.");
            *last = Some(reason.to_owned());
            true
        }
    }

    /// Loads every row: a setup becomes aborted, a live trade is served again and watched from
    /// its start height. Returns whether every live record loaded, and the coins that setup rows
    /// list. A trade that an earlier, failed open already loaded is skipped, so a retry loads and
    /// watches each trade once.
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
        for row in store.trades()? {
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
                        let reason = loaded.err().map_or_else(
                            || "another trade id or network".to_owned(),
                            |e| e.to_string(),
                        );
                        error!(trade_id, reason, "A stored trade cannot be loaded.");
                        lock(&self.unavailable).insert(trade_id, Unavailable::Unloadable);
                        reloaded.all_loaded = false;
                    }
                },
                RowStatus::Setup | RowStatus::Aborted => {
                    let coins = setup_coins(&trade_id, &row.record);
                    if row.status == RowStatus::Setup {
                        // Kept at once, so that an open that fails after this abort, or on a
                        // write that was applied all the same, leaves the coins to the next
                        // one, which reads the row as aborted. No release runs before an open
                        // succeeds, and the next one aborts a row that is still a setup.
                        let aborted = store.abort_setup(&trade_id);
                        if !matches!(aborted, Ok(false)) && !coins.is_empty() {
                            lock(&self.releases).insert(trade_id.clone(), coins);
                        }
                        if aborted? {
                            info!(trade_id, "Trade setup aborted by the restart.");
                        } else {
                            error!(
                                trade_id,
                                "A trade setup went on while it was being aborted: another daemon \
                                 may use this directory."
                            );
                        }
                    } else if !coins.is_empty() && !lock(&self.releases).contains_key(&trade_id) {
                        reloaded.leftovers.push((trade_id.clone(), coins));
                    }
                    lock(&self.unavailable).insert(trade_id, Unavailable::Aborted);
                }
            }
        }
        Ok(reloaded)
    }

    /// Releases at open the coins that aborted setup rows list (see the release rule): those of
    /// the setups that this or an earlier, failed open aborted always, and `leftovers` only when
    /// the caller found every record and entry loaded. A wallet that is busy or fails leaves
    /// them to [`Self::retry_releases`].
    async fn release_at_open(
        &self,
        store: &TradeStore,
        models: &TradeModelMemoryStore,
        wallet: &dyn TradeWallet,
        leftovers: Vec<(String, Vec<OutPoint>)>,
    ) {
        // Before the store is open no abort runs, so every pending release is of a setup that
        // an open aborted.
        let setups: Vec<_> = lock(&self.releases)
            .iter()
            .map(|(id, coins)| (id.clone(), coins.clone()))
            .collect();
        if setups.is_empty() && leftovers.is_empty() {
            return;
        }
        let Ok(mut wallet) = wallet.lock().await else {
            warn!("The wallet is not available: the coins of aborted setups are released later.");
            lock(&self.releases).extend(leftovers);
            return;
        };
        for (trade_id, coins) in setups.into_iter().chain(leftovers) {
            self.release_coins(Some(store), &mut *wallet, models, &trade_id, coins);
        }
    }

    /// Has the engine watch a reloaded trade from its start height, less the blocks a reorg may
    /// have moved: the deposit may be in a block mined while the daemon was down (RP-03). Returns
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

    /// `FAILED_PRECONDITION` for a stored trade that is not served, `None` for any other.
    pub(crate) fn unavailable(&self, trade_id: &str) -> Option<Status> {
        self.unavailable_kind(trade_id).map(Unavailable::status)
    }

    pub(crate) fn unavailable_kind(&self, trade_id: &str) -> Option<Unavailable> {
        lock(&self.unavailable).get(trade_id).copied()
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
                Ok(Some(row)) if is_live_row(&row, state_seq, &record) => {
                    // An earlier commit whose outcome was unknown wrote this very row.
                    info!(
                        trade_id = model.trade_id(),
                        state_seq, "A trade commit was already on disk."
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
    /// leaves a lock that no row lists, which only the stray sweep at a clean open releases.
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
                Ok(false) if is_aborted_on_disk(&store, trade_id)? => {
                    info!(trade_id, "A setup abort was already on disk.");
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
            Some(owned) => {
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

    /// The coins of the aborted setup `trade_id` that the release rule holds back in this run.
    pub(crate) fn held_back(&self, trade_id: &str) -> Vec<OutPoint> {
        lock(&self.held_back)
            .get(trade_id)
            .cloned()
            .unwrap_or_default()
    }

    /// The coins that the trades in `models` and the queued txs spend: a deposit's inputs, or a
    /// setup's own half deposit's. `None` if one of them cannot be read.
    fn coins_of_trades(&self, models: &TradeModelMemoryStore) -> Option<BTreeSet<OutPoint>> {
        let queued = self
            .outbox
            .as_ref()
            .map(|outbox| outbox.entries())
            .unwrap_or_default();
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
    /// The same goes for a Deposit Tx that was seen in a block, which no record holds.
    fn reload_keeping_share(&self, model: &mut TradeModel) {
        let received = model.peer_private_key_share_for_my_output();
        let seen = model.deposit_seen();
        self.reload_model(model);
        model.keep_deposit_seen(seen);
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
                self.reload_keeping_share(model);
                if let Err(e) = outcome {
                    warn!(trade_id = model.trade_id(), error = %e, "A failed step was not committed.");
                }
                Err(failure)
            }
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

/// The coins that the record of a setup or aborted row lists; none, with an error logged, for a
/// record that does not decode: its coins are then left to the stray sweep.
fn setup_coins(trade_id: &str, record: &[u8]) -> Vec<OutPoint> {
    let decoded = pb::SetupRecord::decode(record)
        .map_err(|e| e.to_string())
        .and_then(|r| {
            r.reserved_coins
                .iter()
                .map(|coin| consensus::deserialize(coin).map_err(|e| e.to_string()))
                .collect::<Result<Vec<OutPoint>, _>>()
        });
    decoded.unwrap_or_else(|e| {
        error!(trade_id, error = %e, "The coins of an aborted setup cannot be read.");
        vec![]
    })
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
                       directory, then restart the daemon, which loads this row.";
const KEEP_RUNNING: &str = "Do not stop the daemon before its data directory is copied and \
                            checked: a restart may lose what only the daemon still knows of the \
                            trade, and over a row that cannot be read the store opens for no trade.";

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

/// Whether the row of `trade_id` is an aborted setup's.
fn is_aborted_on_disk(store: &TradeStore, trade_id: &str) -> Result<bool, Status> {
    let row = store.trade(trade_id).map_err(store_failure)?;
    Ok(row.is_some_and(|row| row.status == RowStatus::Aborted))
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
/// changes nothing. A wallet that is busy or fails is left as it is; the coin is then tried at
/// the next open.
async fn lock_queued_child_coins(queued: &[OutboxEntry], wallet: &dyn TradeWallet) {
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
    if coins.is_empty() {
        return;
    }
    let Ok(mut wallet) = wallet.lock().await else {
        return;
    };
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

/// Releases every wallet coin lock that neither a reloaded trade's deposit nor a queued outbox
/// entry spends. A trade's half deposit locks coins (`psbt::reserve_inputs`), and so does the
/// CPFP child of a Warning Tx, which stays queued until it is final; a lock without either is
/// left by a setup that a restart aborted (INV-0004-04), or by a child that left the outbox. The
/// wallet's holds of Redirect reserves (ADR-0003 D4 (e)) are reconciled here too: a hold of a
/// trade that is gone or released ends, a lost hold of a held reserve is taken again, and a held
/// coin keeps its lock. A lock of any other kind must not be added without changing this sweep.
/// It fails closed: if the inputs of one trade cannot be read, or an outbox entry did not load,
/// its coins cannot be told from stray ones, so nothing is released. A wallet that is busy or
/// fails is left as it is.
async fn release_stray_coin_locks(
    models: &TradeModelMemoryStore,
    queued: &[OutboxEntry],
    wallet: &dyn TradeWallet,
) {
    let models: Vec<_> = lock(models).values().map(Arc::clone).collect();
    // The trades whose Redirect reserve is held (ADR-0003 D4 (e)), and the holds to restore.
    let mut holders = BTreeSet::new();
    let mut holds = vec![];
    let mut owned: BTreeSet<OutPoint> = queued
        .iter()
        .flat_map(|entry| entry.submission.txs())
        .flat_map(|tx| tx.input.iter().map(|input| input.previous_output))
        .collect();
    for model in &models {
        let inputs = match model.lock() {
            Ok(model) => {
                if model.redirect_reserve_held() {
                    holders.insert(model.trade_id().to_owned());
                    match model.redirect_reserve() {
                        Ok(Some(reserve)) => {
                            holds.push((model.trade_id().to_owned(), reserve.outpoint));
                        }
                        Ok(None) => {}
                        Err(e) => {
                            error!(trade_id = model.trade_id(), error = %e, "The Redirect reserve is unreadable.");
                        }
                    }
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
    let Ok(mut wallet) = wallet.lock().await else {
        return;
    };
    // A hold whose trade is gone (a setup the restart aborted) or released ends; a live trade's
    // hold that the wallet lost is taken again.
    let owners: BTreeSet<String> = wallet
        .reserved_utxos()
        .into_iter()
        .map(|(_, owner)| owner)
        .collect();
    for owner in owners.difference(&holders) {
        match wallet.release_utxos(owner) {
            Ok(coins) => {
                for coin in coins {
                    info!(trade_id = owner, %coin, "Redirect reserve of an ended trade released.");
                }
            }
            Err(e) => warn!(trade_id = owner, error = %e, "A Redirect reserve stays held."),
        }
    }
    for (trade_id, coin) in &holds {
        if let Err(e) = wallet.reserve_utxos(trade_id, &[*coin]) {
            warn!(trade_id, %coin, error = %e, "The Redirect reserve of a trade is not held.");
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
        pub(crate) open: std::sync::atomic::AtomicBool,
        pub(crate) tip_height: Option<u32>,
        pub(crate) network: Network,
        /// The calls of [`TradeWallet::lock`] so far, each counted before it waits.
        pub(crate) lock_calls: std::sync::atomic::AtomicUsize,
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
            self.lock_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(tokio::sync::MutexGuard::map(
                self.wallet.lock().await,
                |wallet| wallet as &mut (dyn ProtocolWalletApi + Send),
            ))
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
            if !self.open.load(std::sync::atomic::Ordering::SeqCst) {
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
        wallet
            .open
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let run = Run::new(dir.path(), &chain);

        let locked = run.durable.open(&run.models, &wallet).await;
        assert_eq!(reason(&locked), Some(Reason::StoreLocked));
        let commit = run.durable.commit(&trade.seller.model);
        assert_eq!(reason(&commit), Some(Reason::StoreLocked));
        let setup = TradeModel::new("t".to_owned(), Role::SellerAsMaker, Network::Regtest);
        let setup = run.durable.add_setup(&setup);
        assert_eq!(reason(&setup), Some(Reason::StoreLocked));
        assert!(!dir.path().join(crate::trade_store::STORE_FILE).exists());

        wallet.open.store(true, std::sync::atomic::Ordering::SeqCst);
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
        // RP-03: the signed trade comes back as committed and is watched again, after every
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
}
