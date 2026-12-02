//! Drives the trades from the chain engine (ADR-0005 D7): syncs the engine, and acts on the
//! status of every tracked trade. Actions follow the status, not the one-off events, so one that
//! fails (the wallet busy, say) is tried again at the next sync; each is idempotent. A sync sends
//! every tx that needs no wallet first, then waits for the wallet at most once, for the wallet
//! work of all its trades. The trade store loads without the wallet, so the same holds for the
//! first sync after a restart: its coin steps are wallet work of that sync.

use std::collections::{BTreeMap, BTreeSet};
use std::mem;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use bdk_wallet::bitcoin::{Amount, BlockHash, FeeRate, OutPoint, Transaction, Txid, Weight};
use chain::ChainApiError;
use chain::observe::{BlockRef, BroadcastOutcome, Submission};
use protocol::chain_watch::{
    ANSWERS_PEER_WARNINGS, FINAL_DEPTH, Party, SpendClass, TRIGGER_DEPTH, WatchedOutput,
};
use protocol::fees::{self, BumpInput};
use protocol::state::{ClosureType, TradeErrorState, TradeState};
use protocol::timelocks::{self, Response, ResponseInput};
use tokio::task;
use tokio::time::{self, MissedTickBehavior};
use tonic::Status;
use tracing::{debug, info, warn};
use wallet::cpfp::{self, CpfpFunding, CpfpRequest};
use wallet::protocol_wallet_api::ProtocolWalletApi;

use crate::chain_engine::{
    ChainEngine, OutboxEntry, SendOutcome, SpendStatus, TradeChainStatus, TradeOracle,
};
use crate::durable_trades::{DurableTrades, StoreState};
use crate::fee_estimate::FeeEstimator;
use crate::protocol::{
    PeerWarningTxResponse, ProtocolErrorKind, TradeModel, TradeModelMemoryStore,
    TradeModelStore as _,
};
use crate::runtime::blocking;
use crate::trade_wallet::TradeWallet;

mod timeouts;

pub(crate) use timeouts::{deposit_timeout, swap_due_tip};

// The driver answers a peer's Warning Tx; `protocol::state` keeps the flag false while a gap of
// INV-0001-21 is known, so a gap that opens again fails the build here.
const _: () = assert!(
    ANSWERS_PEER_WARNINGS,
    "a gap of INV-0001-21 is known: the chain driver must not answer peer Warning Txs"
);

/// The shortest time between two syncs; a zero period would make the tick panic.
pub const MIN_INTERVAL: Duration = Duration::from_millis(10);

/// The failed syncs in a row after which the statuses say they may be out of date.
pub const STALE_AFTER_FAILED_SYNCS: u32 = 3;

/// The message the driver logs at debug level at the end of each sync, after its wallet work and
/// the sends that follow it: the end of what the sync committed, which no status shows. The
/// regtest tests wait for it before they compare stored state or reorg a spend.
pub const SYNC_END_LOG: &str = "Chain sync acted on.";

/// The message logged when the wallet's hold of a released Redirect reserve ends, by the driver
/// and, after a restart whose first sync stores the release before its wallet work, by the stray
/// sweep of the trade store. The regtest test of the deposit timeout waits for it.
pub const RESERVE_RELEASED_LOG: &str = "Redirect reserve released.";

/// How long a sync waits for a busy wallet, once, for all its wallet work. A wait that runs out
/// leaves the work to the next sync.
const DRIVER_WALLET_WAIT: Duration = Duration::from_secs(30);

pub struct ChainDriver {
    pub(crate) engine: Arc<ChainEngine>,
    pub(crate) trade_models: Arc<TradeModelMemoryStore>,
    pub(crate) trade_wallet: Option<Arc<dyn TradeWallet>>,
    pub(crate) durable: Arc<DurableTrades>,
    /// The market input of the Penalty and claim targets (ADR-0003 D1): the daemon's estimator,
    /// which holds the client's pushed estimate (`SetFeeRateEstimate`) too.
    pub(crate) fee_estimator: Arc<FeeEstimator>,
    pub(crate) memory: DriverMemory,
}

/// What the driver keeps between syncs within one run. None of it is needed after a restart:
/// the obligations are in the chain, the trade store and the outbox. Each map holds at most one
/// entry per trade tracked in the run and keeps it until the process ends.
#[derive(Default)]
pub(crate) struct DriverMemory(Mutex<Memory>);

#[derive(Default)]
struct Memory {
    /// The tip of the first sync, `t_start` of ADR-0002 D5.
    start_tip: Option<u32>,
    /// The confirmed spends of each trade not yet final, by txid: the evidence of a reorg.
    confirmed: BTreeMap<String, BTreeMap<Txid, BlockRef>>,
    /// The tip at which a trade's Penalty Tx was last signed anew.
    penalty_signed_at: BTreeMap<String, u32>,
    /// The tip at which a trade's script-path claim was last signed.
    claim_signed_at: BTreeMap<String, u32>,
    /// The tip at which a trade's queued Redirect Tx, alone or in a package, was last looked at
    /// for a new child.
    redirect_child_at: BTreeMap<String, u32>,
    /// The tip at which a trade's Swap Tx, queued alone, was last looked at for a child.
    swap_child_at: BTreeMap<String, u32>,
    /// The tip at which a trade's Redirect Tx last got a CPFP child, the start of its interval.
    redirect_child_built_at: BTreeMap<String, u32>,
    /// The wallet coins of each queued CPFP child, by the txid of its entry.
    child_coins: BTreeMap<Txid, BTreeSet<OutPoint>>,
    /// The coins of dropped children still to unlock, kept until their unlock succeeds.
    unlock_due: BTreeSet<OutPoint>,
    /// The trades whose released Redirect reserve the wallet no longer holds. It only saves a
    /// wallet call per sync and is no state: after a restart each released trade's hold is ended
    /// once more, which changes nothing.
    reserve_released: BTreeSet<String>,
    /// The trades whose dead Custom Payout Tx the wallet forgot, as for `reserve_released`.
    payout_forgotten: BTreeSet<String>,
    /// How long a sync waits for the wallet; none is [`DRIVER_WALLET_WAIT`].
    wallet_wait: Option<Duration>,
    /// The syncs with wallet work in a row whose work did not run, as the wallet stayed busy or
    /// failed; a sync with none leaves it. A wait that runs out gives up its place in the
    /// wallet's queue, so nothing bounds this streak.
    missed_wallet_syncs: u32,
    /// Run once when a sync reaches its wallet phase, for a test that changes the world there.
    #[cfg(test)]
    at_wallet_phase: Option<Box<dyn FnOnce() + Send>>,
    /// Run once before a sync sends what its wallet work left, as `at_wallet_phase`.
    #[cfg(test)]
    before_sends: Option<Box<dyn FnOnce() + Send>>,
}

impl DriverMemory {
    fn lock(&self) -> MutexGuard<'_, Memory> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sets how long a sync waits for the wallet.
    #[cfg(test)]
    pub(crate) fn set_wallet_wait(&self, wait: Duration) {
        self.lock().wallet_wait = Some(wait);
    }

    /// The syncs in a row whose wallet work did not run.
    #[cfg(test)]
    pub(crate) fn missed_wallet_syncs(&self) -> u32 {
        self.lock().missed_wallet_syncs
    }

    /// Runs `hook` once, when the next sync reaches its wallet phase.
    #[cfg(test)]
    pub(crate) fn at_wallet_phase(&self, hook: impl FnOnce() + Send + 'static) {
        self.lock().at_wallet_phase = Some(Box::new(hook));
    }

    /// Runs `hook` once, before the next sync sends what its wallet work left.
    #[cfg(test)]
    pub(crate) fn before_sends(&self, hook: impl FnOnce() + Send + 'static) {
        self.lock().before_sends = Some(Box::new(hook));
    }
}

/// Reads the keys of the trades for the engine. It locks a trade model only briefly, under the
/// engine's scan lock, so no code may await a sync while it holds a trade model. The engine
/// never locks a trade model while it holds its registry or its outbox, so a handler may track,
/// enqueue and the like with a trade model locked.
struct ModelOracle<'a>(&'a TradeModelMemoryStore);

impl ModelOracle<'_> {
    /// `ask` of the trade's model; false, with a warning, if its state is unusable, so a spend
    /// it would have recognised shows as unknown and is alerted on, never silently.
    fn ask(&self, trade_id: &str, ask: impl FnOnce(&TradeModel) -> bool) -> bool {
        let Some(model) = self.0.get_trade_model(trade_id) else {
            return false;
        };
        let Ok(model) = model.lock() else {
            warn!(
                trade_id,
                "The trade state is unusable: its spends cannot be classified."
            );
            return false;
        };
        ask(&model)
    }
}

impl TradeOracle for ModelOracle<'_> {
    fn holds_seller_payout_key(&self, trade_id: &str) -> bool {
        self.ask(trade_id, TradeModel::has_sellers_share_for_my_output)
    }

    fn reveals_sellers_share(&self, trade_id: &str, tx: &Transaction) -> bool {
        self.ask(trade_id, |model| model.reveals_sellers_share(tx))
    }
}

impl ChainDriver {
    /// Syncs every `interval` (at least [`MIN_INTERVAL`]) until the runtime shuts down. A failed
    /// sync is retried at the next tick: the watcher keeps what it had.
    pub async fn run(self, interval: Duration) {
        let mut ticker = time::interval(interval.max(MIN_INTERVAL));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut failed_syncs = 0;
        loop {
            ticker.tick().await;
            self.tick(&mut failed_syncs).await;
        }
    }

    /// One sync. From [`STALE_AFTER_FAILED_SYNCS`] failed ones in a row on, the statuses carry
    /// the engine's stale alert until a sync succeeds.
    pub(crate) async fn tick(&self, failed_syncs: &mut u32) {
        // The stored trades are watched from the first tick after the wallet opens, also with
        // no `Musig` call, and also while the wallet is held.
        if let Some(trade_wallet) = &self.trade_wallet {
            if let Err(e) = self
                .durable
                .load_by_driver(&self.trade_models, &**trade_wallet)
                .await
            {
                debug!(error = %e, "The trade store is not open or not synced yet.");
            }
        }
        match self.sync_once().await {
            Ok(()) => *failed_syncs = 0,
            // Neither a failure nor a success: the filter node syncs again after a stop that
            // is part of how `bip157` runs, for a bounded time.
            Err(e) if chain::cbf::is_planned_restart(&e) => {
                info!(error = %e, "Chain sync waits for the compact block filter node.");
            }
            Err(e) => {
                *failed_syncs = failed_syncs.saturating_add(1);
                warn!(error = %e, failed_syncs, "Chain sync failed; retrying at the next tick.");
                if *failed_syncs >= STALE_AFTER_FAILED_SYNCS {
                    self.engine.mark_stale();
                }
            }
        }
    }

    pub async fn sync_once(&self) -> Result<(), ChainApiError> {
        let events = self.engine.sync(&ModelOracle(&self.trade_models)).await?;
        for event in &events {
            info!(
                trade_id = event.trade_id,
                class = ?event.spend.class,
                txid = %event.spend.txid,
                confirmations = event.spend.confirmations,
                "Trade output spent."
            );
        }
        let dropped = self.dropped_child_coins();
        let mut work = vec![];
        let mut market = None;
        let trades = self.engine.tracked_ids();
        for trade_id in &trades {
            let status = self.engine.subscribe(trade_id).borrow().clone();
            if let Some(status) = status {
                if market.is_none() && needs_relay_floor(&status) {
                    market = Some(self.market().await);
                }
                self.act(trade_id, &status, market.unwrap_or_default(), &mut work)
                    .await;
            }
        }
        self.wallet_phase(dropped, work).await;
        debug!(trades = trades.len(), "{SYNC_END_LOG}");
        Ok(())
    }

    /// The relay floor and the fee estimate, read once per sync and with no trade locked.
    async fn market(&self) -> Market {
        let estimate = self.fee_estimator.estimate(Instant::now()).await.rate();
        Market {
            relay_floor: self.engine.relay_floor().await,
            estimate,
        }
    }

    /// The closures, answers and due txs that `status` calls for (ADR-0005 D7). Each is derived
    /// from the chain and the model as they are now, so one that fails is taken again at the next
    /// sync, also after a restart. No answer and no due tx waits for the commit of a chain fact
    /// (INV-0004-28), and none that needs no wallet waits for the wallet: what needs it, a CPFP
    /// child with the send of its parent among it, goes into `work`, for the wallet phase at the
    /// end of the sync.
    async fn act(
        &self,
        trade_id: &str,
        status: &TradeChainStatus,
        market: Market,
        work: &mut Vec<(String, WalletWork)>,
    ) {
        if let Some(swap) = swap_to_close_on(status) {
            if self.closes_on_swap(trade_id) {
                let (swap_tx, block) = (Arc::clone(&swap.tx), swap.block.hash);
                work.push((
                    trade_id.to_owned(),
                    WalletWork::CloseOnSwap { swap_tx, block },
                ));
            }
        }
        let Some(model) = self.trade_models.get_trade_model(trade_id) else {
            return;
        };
        let market = self.market_of(trade_id, &model, status, market).await;
        let start_tip = *self
            .memory
            .lock()
            .start_tip
            .get_or_insert(status.tip_height);
        let degraded = self.durable.is_degraded(trade_id);
        let (entry, reclaim, reserve_released, dead_payout, queued) = {
            let Ok(mut model) = model.lock() else {
                warn!(
                    trade_id,
                    "The trade state is unusable: its chain facts are not acted on."
                );
                return;
            };
            // A failure holds up nothing below, as the peer's Claim Tx does not wait either: the
            // model is the committed one again if it has one that loads, the answers and due txs
            // come from it and the chain, and what else follows has a commit of its own or depends
            // on the chain, the committed deposit clock and a Deposit Tx seen in a block.
            if let Err(e) = self.record_facts(&mut model, status) {
                warn!(trade_id, error = %e, "The chain facts of the trade are not stored; retrying, and acting on them all the same.");
            }
            if let Err(e) = self.store_payout_send(&mut model) {
                warn!(trade_id, error = %e, "The custom payout's send outcome is not stored; retrying.");
            }
            let queued = self.engine.queued_for(trade_id);
            // A queued tx that may spend the reserve keeps it held, so one that cannot be read
            // does too.
            let may_release = !self.durable.may_miss_queued_tx(trade_id);
            if may_release {
                if let Err(e) = self.settle_reserve(&mut model, status) {
                    warn!(trade_id, error = %e, "The Redirect reserve's release is not stored; retrying.");
                }
            }
            let reserve_released = may_release && self.reserve_hold_ends(&model);
            let facts = Facts {
                status,
                start_tip,
                relay_floor: market.relay_floor,
                estimate: market.estimate,
                degraded,
                queued: &queued,
            };
            let reclaim = timeouts::due_reclaim(&model, &facts);
            let next = self.due_tx(&mut model, &facts);
            let dead_payout = dead_custom_payout(&model, status);
            (next, reclaim, reserve_released, dead_payout, queued)
        };
        // The trade's wallet work, in this order after its key import, each step only if its
        // checks that need no wallet call for it.
        if let Some(reclaim) = reclaim {
            self.on_reclaim(trade_id, reclaim, work);
        }
        let has_wallet = self.trade_wallet.is_some();
        if has_wallet && reserve_released && !self.memory.lock().reserve_released.contains(trade_id)
        {
            work.push((trade_id.to_owned(), WalletWork::ReleaseHold));
        }
        if let Some((payout, winner)) = dead_payout {
            if has_wallet && !self.memory.lock().payout_forgotten.contains(trade_id) {
                work.push((
                    trade_id.to_owned(),
                    WalletWork::ForgetPayout { payout, winner },
                ));
            }
        }
        let Some(mut next) = entry else {
            return;
        };
        trade_id.clone_into(&mut next.entry.trade_id);
        if let Some(child_for) = next.child.take() {
            let fresh = !queued.iter().any(|q| q.txid() == next.entry.txid());
            // The parent first: the change of a child takes a fresh address of the wallet, so none
            // is built at every sync while the outbox takes no entry.
            if child_for.replaces().is_none() && !self.queue(&next) {
                return;
            }
            let child = Box::new(ChildWork {
                next,
                child_for,
                tip: status.tip_height,
                fresh,
            });
            if has_wallet {
                work.push((trade_id.to_owned(), WalletWork::Child(child)));
            } else if let Some(next) = self.after_child(trade_id, *child, ChildOutcome::NotBuilt) {
                self.send(trade_id, next).await;
            }
            return;
        }
        self.send(trade_id, next).await;
    }

    /// Takes the wallet once for the wallet work of the sync: the coin steps that a restart left
    /// first, before any coin is selected, locked or released, then the coins of dropped
    /// children, so that a child built after can take them, then the steps of each trade in the
    /// order they were found. It waits at most [`DRIVER_WALLET_WAIT`] for any wallet work,
    /// housekeeping or the coin steps alone included, since only a waiter keeps its place in the
    /// wallet's queue against a wallet held briefly at each sync; a wallet that stays busy or
    /// fails leaves every step to the next sync, and so does a trade store that is kept and not
    /// loaded. What the steps built goes out once the wallet is free again, as no broadcast holds
    /// it (ADR-0005 D8).
    async fn wallet_phase(&self, dropped: BTreeSet<OutPoint>, work: Vec<(String, WalletWork)>) {
        let Some(trade_wallet) = &self.trade_wallet else {
            return;
        };
        #[cfg(test)]
        {
            let hook = self.memory.lock().at_wallet_phase.take();
            if let Some(hook) = hook {
                hook();
            }
        }
        let reconcile = self.durable.reconcile_pending();
        if dropped.is_empty() && work.is_empty() && !reconcile {
            return;
        }
        let steps = work.len() + usize::from(!dropped.is_empty()) + usize::from(reconcile);
        // A store that is kept and not loaded, as after a load that failed, leaves the coin steps
        // of the start unknown, so no coin is selected, locked or released for a trade before a
        // load: the work waits for a later sync, as behind a busy wallet. A load is never undone,
        // so one found here holds under the wallet too.
        let loaded = !matches!(
            self.durable.store_state(trade_wallet.network()),
            StoreState::Loading { .. }
        );
        let outgoing = if loaded {
            // Read here rather than when a trade is acted on, so that a slow read holds up no
            // later trade's sends, and before the wallet is taken, so that it never holds the
            // wallet. Once per sync, for every reclaim.
            let reclaims = work
                .iter()
                .any(|(_, step)| matches!(step, WalletWork::Reclaim { .. }));
            let market = if reclaims {
                self.market().await
            } else {
                Market::default()
            };
            self.wallet_work(&**trade_wallet, dropped, work, steps, market)
                .await
        } else {
            debug!(
                steps,
                "The trade store is not loaded: the wallet work of the sync waits for a load."
            );
            work.into_iter()
                .filter_map(|(trade_id, step)| self.without_wallet(&trade_id, step))
                .collect()
        };
        #[cfg(test)]
        {
            let hook = self.memory.lock().before_sends.take();
            if let Some(hook) = hook {
                hook();
            }
        }
        for out in outgoing {
            match out {
                Outgoing::Tx(trade_id, next) => self.send(&trade_id, *next).await,
                Outgoing::Reclaim(trade_id, built) => self.send_reclaim(&trade_id, built).await,
            }
        }
    }

    /// The wallet work of [`Self::wallet_phase`] with the wallet, if it gets it in time, and what
    /// it leaves to send.
    async fn wallet_work(
        &self,
        trade_wallet: &dyn TradeWallet,
        dropped: BTreeSet<OutPoint>,
        work: Vec<(String, WalletWork)>,
        steps: usize,
        market: Market,
    ) -> Vec<Outgoing> {
        let wait = self.memory.lock().wallet_wait.unwrap_or(DRIVER_WALLET_WAIT);
        let started = Instant::now();
        match time::timeout(wait, trade_wallet.lock()).await {
            Ok(Ok(mut wallet)) => {
                let missed = mem::take(&mut self.memory.lock().missed_wallet_syncs);
                if missed > 0 {
                    info!(steps, waited = ?started.elapsed(), missed, "The wallet work of the sync runs.");
                } else {
                    debug!(steps, waited = ?started.elapsed(), "The wallet work of the sync runs.");
                }
                let holds = Instant::now();
                // Its writes wait for the disk, and its coins have no bound.
                blocking(|| self.durable.reconcile(&self.trade_models, &mut *wallet));
                self.release_dropped_child_coins(&dropped, &mut *wallet);
                let outgoing = work
                    .into_iter()
                    .filter_map(|(trade_id, step)| {
                        self.wallet_step(&trade_id, step, market, &mut *wallet)
                    })
                    .collect();
                drop(wallet);
                let held_ms = holds.elapsed().as_millis();
                debug!(
                    steps,
                    held_ms, missed, "The wallet work of the sync held the wallet."
                );
                outgoing
            }
            locked => {
                let missed = {
                    let mut memory = self.memory.lock();
                    memory.missed_wallet_syncs = memory.missed_wallet_syncs.saturating_add(1);
                    memory.missed_wallet_syncs
                };
                match locked {
                    Ok(Err(e)) => {
                        warn!(steps, missed, error = %e, "The wallet is unavailable: its work waits for the next sync.");
                    }
                    _ => {
                        warn!(steps, missed, waited = ?wait, "The wallet stayed busy: its work waits for the next sync.");
                    }
                }
                work.into_iter()
                    .filter_map(|(trade_id, step)| self.without_wallet(&trade_id, step))
                    .collect()
            }
        }
    }

    /// One step of the wallet phase, with the wallet held; what it leaves to send. A reclaim
    /// pays the rate of `market`.
    fn wallet_step(
        &self,
        trade_id: &str,
        step: WalletWork,
        market: Market,
        wallet: &mut (dyn ProtocolWalletApi + Send),
    ) -> Option<Outgoing> {
        match step {
            WalletWork::CloseOnSwap { swap_tx, block } => {
                self.close_on_swap(trade_id, &swap_tx, block, wallet);
                None
            }
            WalletWork::Reclaim { due } => self
                .build_reclaim(trade_id, due, market, wallet)
                .map(|built| Outgoing::Reclaim(trade_id.to_owned(), built)),
            WalletWork::ReleaseHold => {
                self.release_reserve_hold(trade_id, wallet);
                None
            }
            WalletWork::ForgetPayout { payout, winner } => {
                self.forget_dead_payout(trade_id, payout, &winner, wallet);
                None
            }
            WalletWork::Child(mut child) => {
                // A parent that left the outbox while the sync waited is no longer to be sent.
                let parent = child.next.entry.txid();
                if !self.engine.is_queued(parent) {
                    debug!(trade_id, %parent, "No CPFP child: its parent left the outbox.");
                    return None;
                }
                let outcome =
                    self.attach_child(trade_id, &mut child.next, &child.child_for, wallet);
                self.after_child(trade_id, *child, outcome)
                    .map(|next| Outgoing::Tx(trade_id.to_owned(), Box::new(next)))
            }
        }
    }

    /// What a step leaves to send when the wallet could not be had: a child's parent, as
    /// [`Self::after_child`] says.
    fn without_wallet(&self, trade_id: &str, step: WalletWork) -> Option<Outgoing> {
        let WalletWork::Child(child) = step else {
            return None;
        };
        self.after_child(trade_id, *child, ChildOutcome::NoWallet)
            .map(|next| Outgoing::Tx(trade_id.to_owned(), Box::new(next)))
    }

    /// The tx to send after a child step: the package; the parent alone if no child was built,
    /// but never in place of a queued package. With no wallet, only a parent that nothing sent
    /// yet goes, as the outbox resubmits a queued one, and the child is looked at again at the
    /// next sync, also within the block.
    fn after_child(
        &self,
        trade_id: &str,
        child: ChildWork,
        outcome: ChildOutcome,
    ) -> Option<NextTx> {
        let ChildWork {
            next,
            child_for,
            tip,
            fresh,
        } = child;
        let no_package = child_for.replaces().is_none();
        match outcome {
            ChildOutcome::Queued => {
                if matches!(child_for.parent, ChildParent::Redirect { .. }) {
                    self.memory
                        .lock()
                        .redirect_child_built_at
                        .insert(trade_id.to_owned(), tip);
                }
                Some(next)
            }
            ChildOutcome::NotBuilt => no_package.then_some(next),
            ChildOutcome::NoWallet => {
                let mut memory = self.memory.lock();
                memory.redirect_child_at.remove(trade_id);
                memory.swap_child_at.remove(trade_id);
                (fresh && no_package).then_some(next)
            }
        }
    }

    /// Sends `next` through the outbox, and settles the queued entry it replaces.
    async fn send(&self, trade_id: &str, next: NextTx) {
        let txid = next.entry.txid();
        if let Some(replaced) = next.replaces {
            // Queued before the old one is forgotten, so a crash in between keeps one of them.
            if !self.queue(&next) {
                return;
            }
            if !next.keep_replaced_until_taken {
                self.engine.forget(replaced);
            }
        }
        match self.engine.broadcast(next.entry).await {
            Ok(outcome) => {
                info!(trade_id, %txid, what = next.what, ?outcome, "Trade tx sent.");
                if let (Some(replaced), true) = (next.replaces, next.keep_replaced_until_taken) {
                    // One entry per escrow: the replaced tx goes once a node took the new one,
                    // else the new one goes and is tried again at the next block. A tx relayed
                    // over P2P is not known to be taken (a peer may drop a replacement), so both
                    // stay queued and the chain decides.
                    if outcome.reached_network() && outcome != BroadcastOutcome::Relayed {
                        self.engine.forget(replaced);
                        debug!(trade_id, %replaced, "The replaced tx left the outbox.");
                    } else if outcome != BroadcastOutcome::Relayed {
                        self.engine.forget(txid);
                        debug!(trade_id, %replaced, "The replaced tx stays queued.");
                    }
                }
            }
            Err(e) => warn!(trade_id, %txid, error = %e, "A trade tx is not queued; retrying."),
        }
    }

    /// Puts the entry of `next` into the outbox, without sending it; false, with a warning, if that
    /// fails.
    fn queue(&self, next: &NextTx) -> bool {
        let entry = &next.entry;
        self.engine
            .enqueue(entry)
            .inspect_err(|e| {
                warn!(trade_id = entry.trade_id, txid = %entry.txid(), what = next.what, error = %e, "A trade tx is not queued; retrying.");
            })
            .is_ok()
    }

    /// The tx the trade sends at this sync: a due Swap Tx or a child for one queued alone, else
    /// the answer of [`Self::next_tx`].
    fn due_tx(&self, model: &mut TradeModel, facts: &Facts<'_>) -> Option<NextTx> {
        let swap = self
            .due_swap(model, facts)
            .or_else(|| self.queued_swap_child(model, facts));
        swap.or_else(|| match self.next_tx(model, facts) {
            Ok(next) => next,
            Err(e) => {
                warn!(trade_id = model.trade_id(), error = %e, "The trade's next tx cannot be built; retrying.");
                None
            }
        })
    }

    /// `market` with what the trade needs besides, read with no trade locked: the floor of a
    /// resumed own Warning Tx, and the market of a due or queued Swap Tx, which may need a child.
    async fn market_of(
        &self,
        trade_id: &str,
        model: &Mutex<TradeModel>,
        status: &TradeChainStatus,
        mut market: Market,
    ) -> Market {
        if market.relay_floor.is_none()
            && model
                .lock()
                .is_ok_and(|m| m.posted_my_warning_tx() && !payout_spent(status))
        {
            market.relay_floor = self.engine.relay_floor().await;
        }
        if market.estimate.is_none() && market.relay_floor.is_none() {
            let queued = self.engine.queued_for(trade_id);
            if model
                .lock()
                .is_ok_and(|m| timeouts::swap_wants_market(&m, status, &queued))
            {
                market = self.market().await;
            }
        }
        market
    }

    /// Moves the model by the confirmed spends of `status` and commits it: the peer's Warning
    /// Tx, the Custom Payout Tx, a closure on an escrow, the end of the deposit timeout, and the
    /// error state of a reorg (ADR-0004 D6). After an error the model is the committed one, if it
    /// has one that loads.
    fn record_facts(
        &self,
        model: &mut TradeModel,
        status: &TradeChainStatus,
    ) -> Result<(), Status> {
        let mut changed = match Self::record_spends(model, status) {
            Ok(changed) => changed,
            // Reloads the model of a stored trade, so that no part of the moves stays in memory
            // only.
            Err(e) => return self.durable.finish(model, Err(e.into())),
        };
        // The deposit timeout ends for good with the Deposit Tx's first block (ADR-0005 D7).
        if status.deposit.confirmations >= TRIGGER_DEPTH {
            changed |= model.stop_deposit_clock();
        }
        let (reorged, seen) = self.check_reorg(model, status);
        if changed || reorged {
            self.durable.finish(model, Ok(()))?;
        }
        // Kept only once the model is committed, so that a failed commit sees the reorg again.
        self.memory
            .lock()
            .confirmed
            .insert(model.trade_id().to_owned(), seen);
        Ok(())
    }

    /// Moves the model by the confirmed spends of `status`, and returns whether it changed.
    fn record_spends(model: &mut TradeModel, status: &TradeChainStatus) -> ModelResult<bool> {
        let me = model.party();
        let mut changed = false;
        for spend in status
            .spends
            .iter()
            .filter(|s| s.confirmations >= TRIGGER_DEPTH)
        {
            changed |= match (spend.watched, spend.class) {
                (
                    WatchedOutput::BuyerPayout | WatchedOutput::SellerPayout,
                    SpendClass::Warning(poster),
                ) if poster != me => model.record_peers_warning(spend.txid, spend.block.hash)?,
                (
                    WatchedOutput::BuyerPayout | WatchedOutput::SellerPayout,
                    SpendClass::CustomPayout,
                ) => model.record_custom_payout(spend.txid, spend.block.hash)?,
                (WatchedOutput::Escrow(_), class) => model.close_on_escrow_spend(class)?,
                _ => false,
            };
        }
        Ok(changed)
    }

    /// Commits the outcome of the finalized custom payout's last submission once it changed, so
    /// that its `sendState` survives a restart. The engine keeps an outcome for at least
    /// one sync after its tx left the outbox, so this sees outcomes of dropped txs too.
    fn store_payout_send(&self, model: &mut TradeModel) -> Result<(), Status> {
        let Some((tx, _, true)) = model.custom_payout() else {
            return Ok(());
        };
        let Some(outcome) = self.engine.last_send(tx.compute_txid()) else {
            return Ok(());
        };
        if model.record_custom_payout_send(outcome) {
            self.durable.finish(model, Ok(()))?;
        }
        Ok(())
    }

    /// Marks the trade's Redirect reserve released once INV-0003-11 lets it go, and never while a
    /// queued tx spends it, whichever trade its entry names. The mark is committed before the
    /// wallet's hold ends, so a crash in between leaves a released record, whose hold the stray
    /// sweep ends at the first use of the wallet after the next load.
    fn settle_reserve(
        &self,
        model: &mut TradeModel,
        status: &TradeChainStatus,
    ) -> Result<(), Status> {
        if !model.redirect_reserve_held()
            || !reserve_release_due(model.holds_peers_escrow_key(), model.party(), status)
        {
            return Ok(());
        }
        let reserve = match model.redirect_reserve() {
            Ok(Some(reserve)) => reserve,
            Ok(None) => return Ok(()),
            Err(e) => {
                warn!(trade_id = model.trade_id(), error = %e,
                    "The Redirect reserve is not found in the deposit; it stays held.");
                return Ok(());
            }
        };
        if self.queue_spends_reserve(model) {
            return Ok(());
        }
        model.release_redirect_reserve();
        if let Err(e) = self.durable.finish(model, Ok(())) {
            // A failed commit reloads the record, which puts the flag back unless the record no
            // longer loads; the hold then must not end on a flag that is not stored.
            model.undo_redirect_reserve_release();
            return Err(e);
        }
        info!(trade_id = model.trade_id(), coin = %reserve.outpoint, "The Redirect reserve is no longer needed.");
        Ok(())
    }

    /// Whether the wallet's hold of the trade's Redirect reserve is to end. It does not while a
    /// queued tx spends it, also if its release was stored before that tx was seen as the trade's.
    fn reserve_hold_ends(&self, model: &TradeModel) -> bool {
        model.redirect_reserve_released() && !self.queue_spends_reserve(model)
    }

    /// Whether a queued tx spends the trade's Redirect reserve, whichever trade its entry names,
    /// or may, as the reserve cannot be read.
    fn queue_spends_reserve(&self, model: &TradeModel) -> bool {
        let Ok(reserve) = model.redirect_reserve() else {
            return true;
        };
        let queued = self.engine.queued_entries();
        let mut spent = queued
            .iter()
            .flat_map(|entry| entry.submission.txs())
            .flat_map(|tx| tx.input.iter().map(|input| input.previous_output));
        reserve.is_some_and(|reserve| spent.any(|coin| coin == reserve.outpoint))
    }

    /// Ends the wallet's hold of a released Redirect reserve, once per run, with the wallet held;
    /// a busy wallet or a failed write is tried again at the next sync.
    fn release_reserve_hold(&self, trade_id: &str, wallet: &mut (dyn ProtocolWalletApi + Send)) {
        if self.memory.lock().reserve_released.contains(trade_id) {
            return;
        }
        match wallet.release_utxos(trade_id) {
            Ok(coins) => {
                for coin in coins {
                    info!(trade_id, %coin, "{RESERVE_RELEASED_LOG}");
                }
                self.memory
                    .lock()
                    .reserve_released
                    .insert(trade_id.to_owned());
            }
            Err(e) => warn!(trade_id, error = %e, "The Redirect reserve stays held; retrying."),
        }
    }

    /// Has the wallet forget our dead Custom Payout Tx (ADR-0006 A4), which `winner` beat, once
    /// per run, with the wallet held; a busy wallet or a refusal, as from a wallet that still sees
    /// the payout confirmed, is tried again at the next sync.
    fn forget_dead_payout(
        &self,
        trade_id: &str,
        payout: Txid,
        winner: &Transaction,
        wallet: &mut (dyn ProtocolWalletApi + Send),
    ) {
        if self.memory.lock().payout_forgotten.contains(trade_id) {
            return;
        }
        match wallet.forget_conflicted_tx(payout, winner) {
            Ok(()) => {
                info!(trade_id, %payout, "A spend that beat our Custom Payout Tx confirmed: the wallet forgot the payout.");
                self.memory
                    .lock()
                    .payout_forgotten
                    .insert(trade_id.to_owned());
            }
            Err(e) => {
                warn!(trade_id, %payout, error = %e, "The dead Custom Payout Tx stays in the wallet; retrying.");
            }
        }
    }

    /// Sets [`TradeErrorState::Reorged`] when a confirmed spend seen before, and not final then,
    /// is no longer in that block of the best chain; clears it once that tx is final again. The
    /// evidence lives in this run only: a reorg while the daemon is down is not seen (impl-notes).
    /// Returns whether the model changed and the spends to compare the next status with.
    fn check_reorg(
        &self,
        model: &mut TradeModel,
        status: &TradeChainStatus,
    ) -> (bool, BTreeMap<Txid, BlockRef>) {
        let seen = self
            .memory
            .lock()
            .confirmed
            .get(model.trade_id())
            .cloned()
            .unwrap_or_default();
        // Every confirmed spend, whatever its class: a tx still in its block is no reorg, also
        // when its class changed, as the Swap Tx's does once the buyer holds the seller's share
        // (it is then the seller's sweep, ADR-0005 D2).
        let current: BTreeMap<Txid, (BlockRef, u32)> = status
            .spends
            .iter()
            .filter(|s| s.confirmations >= TRIGGER_DEPTH)
            .map(|s| (s.txid, (s.block, s.confirmations)))
            .collect();
        let mut changed = false;
        for (txid, block) in &seen {
            if current
                .get(txid)
                .is_none_or(|(now, _)| now.hash != block.hash)
            {
                changed |= model.set_reorged(*txid, block.hash);
            }
        }
        let final_again = match model.error_state() {
            Some(TradeErrorState::Reorged { txid, .. }) => {
                current.get(txid).is_some_and(|(_, c)| *c >= FINAL_DEPTH)
            }
            _ => false,
        };
        if final_again {
            changed |= model.clear_reorged();
        }
        // The spends that move the state, and those seen before, until they are final.
        let moving: BTreeSet<Txid> = status
            .spends
            .iter()
            .filter(|s| moves_state(s.class))
            .map(|s| s.txid)
            .collect();
        let seen = current
            .into_iter()
            .filter(|(txid, (_, c))| {
                *c < FINAL_DEPTH && (moving.contains(txid) || seen.contains_key(txid))
            })
            .map(|(txid, (block, _))| (txid, block))
            .collect();
        (changed, seen)
    }

    /// The tx that the trade's chain view calls for next, if any (ADR-0001 D6, ADR-0002 D5,
    /// ADR-0003 D4): the answer to a confirmed peer Warning Tx, or our claim of our own escrow.
    fn next_tx(&self, model: &TradeModel, facts: &Facts<'_>) -> ModelResult<Option<NextTx>> {
        let me = model.party();
        let status = facts.status;
        let tip = status.tip_height;
        let escrow_spent = |party| {
            status
                .spends
                .iter()
                .any(|s| s.watched == WatchedOutput::Escrow(party))
        };
        let warning = |poster| {
            status.spends.iter().find(|s| {
                s.class == SpendClass::Warning(poster)
                    && s.confirmations >= TRIGGER_DEPTH
                    && matches!(
                        s.watched,
                        WatchedOutput::BuyerPayout | WatchedOutput::SellerPayout
                    )
            })
        };
        let peer = other(me);
        if let Some(peers_warning) = warning(peer).filter(|_| !escrow_spent(peer)) {
            return self.answer(model, facts, peers_warning.block.height);
        }
        if let Some(own_warning) = warning(me).filter(|_| !escrow_spent(me)) {
            let claim_from = model.timelocks().first_claim_tip(own_warning.block.height);
            if tip < claim_from {
                return Ok(None);
            }
            return self.claim(model, facts);
        }
        if let Some(next) = Self::resume_custom_payout(model, facts) {
            return Ok(Some(next));
        }
        if model.posted_my_warning_tx() {
            return Self::resume_warning(model, facts);
        }
        Ok(None)
    }

    /// Our finalized Custom Payout Tx, for a trade whose `CustomCloseTrade` stored it but stopped
    /// before the outbox entry, or whose entry is gone (ADR-0006 D5, ADR-0005 D8): while neither
    /// deposit payout is spent, in a block or not, and nothing queues it.
    fn resume_custom_payout(model: &TradeModel, facts: &Facts<'_>) -> Option<NextTx> {
        if !matches!(
            model.state(),
            TradeState::CustomPayoutSigned | TradeState::TradeClosed(ClosureType::Custom)
        ) {
            return None;
        }
        let tx = model.signed_custom_payout_tx().ok()?;
        let txid = tx.compute_txid();
        if payout_spent(facts.status) || facts.queued.iter().any(|e| e.txid() == txid) {
            return None;
        }
        Some(NextTx::single(tx.clone(), "Custom Payout Tx, resumed"))
    }

    /// Our Warning Tx, alone, for an own Warning state whose step stopped before the outbox entry
    /// and was not called again (ADR-0005 D8): from its first valid tip, while no deposit payout
    /// is spent and nothing queues it, and only if its presigned rate meets the relay floor, as
    /// a child needs the wallet and is `PublishWarningTx`'s to build. An error state does not
    /// stop it: INV-0004-10 refuses a new decision to post, and this sends the Warning Tx that
    /// the trade decided on already, as its outbox entry would (INV-0001-25), such as one that a
    /// reorg took out of the chain after the engine dropped its final entry.
    fn resume_warning(model: &TradeModel, facts: &Facts<'_>) -> ModelResult<Option<NextTx>> {
        let status = facts.status;
        let own = model.my_warning_tx()?;
        let txid = own.tx.compute_txid();
        let valid = status
            .deposit
            .block_height
            .is_some_and(|h| status.tip_height >= model.timelocks().first_warning_tip(h));
        let relayable = facts
            .relay_floor
            .is_some_and(|floor| own.fee / own.tx.weight() >= floor);
        if !valid
            || !relayable
            || payout_spent(status)
            || facts.queued.iter().any(|e| e.txid() == txid)
        {
            return Ok(None);
        }
        Ok(Some(NextTx::single(own.tx, "own Warning Tx, resumed")))
    }

    /// The Redirect or Penalty Tx, once [`timelocks::choose_response`] calls for it, and a new
    /// Penalty Tx at the bumped rate once [`fees::should_bump`] does (INV-0003-09).
    fn answer(
        &self,
        model: &TradeModel,
        facts: &Facts<'_>,
        warning_height: u32,
    ) -> ModelResult<Option<NextTx>> {
        let tip = facts.status.tip_height;
        let input = ResponseInput {
            key_held: model.holds_peers_escrow_key(),
            warning_height,
            start_tip: facts.start_tip,
            messages_processed: false,
            tip,
        };
        let escrow = model.peers_escrow()?;
        let queued = queued_spend_of(facts.queued, escrow.outpoint);
        match timelocks::choose_response(&model.timelocks(), &model.timing(), &input) {
            Response::Redirect => self.redirect(model, facts, queued, warning_height),
            Response::Penalty if facts.degraded => self.stored_answer(model, facts, &input, queued),
            Response::Penalty => {
                // A Redirect Tx queued before the key arrived is replaced at once, a queued
                // Penalty Tx by a bumped one. Picked by txid, as a crash between the enqueue of
                // a replacement and the forget of the old entry leaves both.
                let redirect = model.my_redirect_tx()?.compute_txid();
                let queued_penalty = facts
                    .queued
                    .iter()
                    .filter(|q| q.txid() != redirect)
                    .find(|q| spends(q, escrow.outpoint));
                let queued_redirect = facts.queued.iter().find(|q| q.txid() == redirect);
                let paid = queued_penalty
                    .map(|q| rate_of(q.submission.main_tx(), escrow.prevout.value))
                    .transpose()?;
                if queued_penalty.is_none()
                    && queued_redirect.is_some()
                    && self.memory.lock().penalty_signed_at.get(model.trade_id()) == Some(&tip)
                {
                    // The node did not take the Penalty Tx in place of the Redirect Tx at this
                    // tip: once per block, not at every sync.
                    return Ok(None);
                }
                let policy = fees::bump_policy(model.network());
                let deadline = model
                    .timing()
                    .response_deadline(&model.timelocks(), warning_height);
                // The interval of a Penalty Tx queued before this run starts at the first sync.
                let since = paid.map(|_| {
                    let mut memory = self.memory.lock();
                    let at = memory
                        .penalty_signed_at
                        .entry(model.trade_id().to_owned())
                        .or_insert(tip);
                    tip.saturating_sub(*at)
                });
                let cap = model.max_penalty_fee_rate()?;
                let target = fees::bump_target(
                    policy,
                    &BumpInput {
                        presigned: model.prepared_fee_rate()?,
                        estimate: facts.estimate,
                        relay_floor: facts.relay_floor,
                        previous_target: paid,
                        blocks_to_deadline: Some(deadline.saturating_sub(tip)),
                        blocks_since_bump: since.unwrap_or(0),
                    },
                )
                .min(cap);
                if paid.is_some_and(|paid| !fees::should_bump(policy, paid, target, false, since)) {
                    return Ok(None);
                }
                let replaced = queued_penalty.or(queued_redirect);
                let needed = replaced
                    .map(|old| replacement_rate(old, escrow.prevout.value, PENALTY_WEIGHT))
                    .transpose()?;
                let rate = match needed {
                    None => target,
                    Some(Some(needed)) if needed <= cap => target.max(needed),
                    Some(Some(needed)) => {
                        debug!(trade_id = model.trade_id(), %needed, %cap,
                            "The Penalty Tx cannot replace the queued tx within its cap.");
                        return Ok(None);
                    }
                    // A package queued without its fee, by an earlier binary: the cap, the most
                    // it may offer.
                    Some(None) => cap,
                };
                let PeerWarningTxResponse::Penalty(tx) =
                    model.response_to_peers_warning_tx(rate)?
                else {
                    return Ok(None);
                };
                self.memory
                    .lock()
                    .penalty_signed_at
                    .insert(model.trade_id().to_owned(), tip);
                let mut next = NextTx::single(tx, "Penalty Tx");
                next.replaces = replaced.map(OutboxEntry::txid);
                // A Redirect Tx that the node keeps confirms in place of a refused Penalty Tx.
                next.keep_replaced_until_taken = queued_penalty.is_none();
                Ok(Some(next))
            }
            _ => Ok(None),
        }
    }

    /// The answer of a degraded trade, which makes no new signature (ADR-0004 D3): the stored
    /// Penalty Tx, or the presigned Redirect Tx when it is due and none is stored (the close paths
    /// compute it, so a key that came in a close that failed after its commit leaves none), as an
    /// unanswered Warning Tx loses the escrow.
    fn stored_answer(
        &self,
        model: &TradeModel,
        facts: &Facts<'_>,
        input: &ResponseInput,
        queued: Option<&OutboxEntry>,
    ) -> ModelResult<Option<NextTx>> {
        if let Ok(tx) = model.signed_penalty_tx() {
            return Ok(queued
                .is_none_or(|q| q.txid() != tx.compute_txid())
                .then(|| NextTx::single(tx.clone(), "stored Penalty Tx")));
        }
        let without_key = ResponseInput {
            key_held: false,
            ..*input
        };
        match timelocks::choose_response(&model.timelocks(), &model.timing(), &without_key) {
            Response::Redirect => self.redirect(model, facts, queued, input.warning_height),
            _ => Ok(None),
        }
    }

    /// Our Redirect Tx, with a CPFP child while its presigned rate is below the target: from the
    /// trade's Redirect reserve while it is held (ADR-0003 D4 (e)), else from wallet coins (D4
    /// (f)), see [`Self::attach_child`]; a wallet that can fund none sends the Redirect Tx alone.
    /// A Redirect Tx queued alone that the target outgrew gets a child at most once per block.
    /// Without a relay floor nothing says that a child is needed, so none is built. A queued
    /// package that pays less than the target, as the relay floor rose or the deadline nears, gets
    /// a replacement child at most once per bump interval, on the same coins first (D4 (d)); one
    /// that cannot be built leaves the package queued as it is, and is tried again at the next
    /// block. The child signs wallet coins only, so a degraded trade gets one too: nothing of the
    /// trade is signed anew.
    fn redirect(
        &self,
        model: &TradeModel,
        facts: &Facts<'_>,
        queued: Option<&OutboxEntry>,
        warning_height: u32,
    ) -> ModelResult<Option<NextTx>> {
        let redirect = model.my_redirect_tx()?;
        let mut queued_alone = false;
        let mut queued_package = None;
        match queued {
            None => {}
            Some(q) if q.txid() == redirect.compute_txid() => {
                match (&q.submission, q.package_fee) {
                    (Submission::Single(_), _) => queued_alone = true,
                    (Submission::Package { parent, child }, Some(fee)) => {
                        queued_package = Some((child, fee, package_rate(fee, parent, child)));
                    }
                    // A package queued without its fee, by an earlier binary: nothing to price a
                    // replacement against.
                    _ => return Ok(None),
                }
            }
            Some(_) => return Ok(None),
        }
        let spent = model.peers_escrow()?.prevout.value;
        let presigned = rate_of(&redirect, spent)?;
        let policy = fees::bump_policy(model.network());
        let tip = facts.status.tip_height;
        // The interval of a package queued before this run starts at the first sync.
        let since = queued_package.map(|_| {
            let mut memory = self.memory.lock();
            let at = memory
                .redirect_child_built_at
                .entry(model.trade_id().to_owned())
                .or_insert(tip);
            tip.saturating_sub(*at)
        });
        let deadline = model
            .timing()
            .response_deadline(&model.timelocks(), warning_height);
        let target = fees::bump_target(
            policy,
            &BumpInput {
                presigned,
                estimate: facts.estimate,
                relay_floor: facts.relay_floor,
                previous_target: queued_package.map(|(_, _, paid)| paid),
                blocks_to_deadline: Some(deadline.saturating_sub(tip)),
                blocks_since_bump: since.unwrap_or(0),
            },
        );
        let wants_child = facts.relay_floor.is_some() && presigned < target;
        if let Some((_, _, paid)) = queued_package {
            if !wants_child || !fees::should_bump(policy, paid, target, false, since) {
                return Ok(None);
            }
        }
        if queued_alone || queued_package.is_some() {
            let tried_at = self
                .memory
                .lock()
                .redirect_child_at
                .insert(model.trade_id().to_owned(), tip);
            if !wants_child || tried_at == Some(tip) {
                return Ok(None);
            }
        }
        let paid = redirect.output.iter().map(|o| o.value).sum();
        let parent_fee = spent
            .checked_sub(paid)
            .ok_or(ProtocolErrorKind::MalformedPreparedTx("own redirect tx"))?;
        let mut next = NextTx::single(redirect, "Redirect Tx");
        next.entry.parent_fee_rate = Some(presigned);
        if wants_child {
            let replaces = queued_package
                .map(|(child, package_fee, _)| {
                    let fee = package_fee
                        .checked_sub(parent_fee)
                        .ok_or(ProtocolErrorKind::MalformedPreparedTx("queued package fee"))?;
                    Ok::<_, ProtocolErrorKind>(QueuedChild {
                        tx: child.clone(),
                        fee,
                    })
                })
                .transpose()?;
            let reserve_rate = fees::reserve_fee_rate(model.prepared_fee_rate()?);
            let reserve = held_reserve(model).map(|outpoint| ReserveFunding {
                outpoint,
                rate: reserve_rate,
                relay_floor: facts.relay_floor,
            });
            next.child = Some(ChildFor {
                own_vout: model.my_redirect_anchor_vout()?,
                parent_fee,
                target,
                max_package_fee: fees::bump_spend_cap(spent),
                parent: ChildParent::Redirect { reserve, replaces },
            });
        }
        Ok(Some(next))
    }

    /// Builds the CPFP child of `next`, queues the package and locks the coins that the child
    /// spends besides the anchor, all with the wallet held, as `PublishWarningTx` does. The
    /// funding is tried in this order: the trade's reserve at the target (ADR-0003 D4 (e)); wallet
    /// coins at the target, if the reserve is not confirmed in the wallet yet or falls short (D4
    /// (f)); for a target past the reserve rate, the reserve at that rate, which it is sized for;
    /// the reserve at the relay floor, so the tx is relayed at least when the spend cap is below
    /// the reserve rate. A child that replaces a queued one takes that child's coins first.
    /// Answers [`ChildOutcome::Queued`] or [`ChildOutcome::NotBuilt`]; the wallet phase answers
    /// [`ChildOutcome::NoWallet`] for a child it could not take the wallet for.
    fn attach_child(
        &self,
        trade_id: &str,
        next: &mut NextTx,
        child_for: &ChildFor,
        wallet: &mut (dyn ProtocolWalletApi + Send),
    ) -> ChildOutcome {
        let parent = next.entry.submission.main_tx().clone();
        let mut fundings = vec![];
        let reserve = child_for.reserve();
        if let Some(reserve) = reserve {
            fundings.push((CpfpFunding::Reserve(reserve.outpoint), child_for.target));
        }
        fundings.push((CpfpFunding::WalletCoins, child_for.target));
        if let Some(reserve) = reserve {
            let floor = reserve.relay_floor;
            let sized = floor.map_or(reserve.rate, |f| reserve.rate.max(f));
            for rate in [Some(sized), floor].into_iter().flatten() {
                let funding = (CpfpFunding::Reserve(reserve.outpoint), rate);
                if rate < child_for.target && fundings.last() != Some(&funding) {
                    fundings.push(funding);
                }
            }
        }
        let mut built = None;
        let mut last_error = None;
        for (funding, target) in fundings {
            let request = CpfpRequest {
                parent: &parent,
                own_vout: child_for.own_vout,
                parent_fee: child_for.parent_fee,
                target,
                funding,
                max_package_fee: child_for.max_package_fee,
                replaces: child_for.replaces().map(|old| &old.tx),
            };
            match wallet.build_cpfp_child(&request) {
                Ok(child) => {
                    built = Some((request, child));
                    break;
                }
                Err(e) => {
                    debug!(trade_id, ?funding, %target, error = %e, "No CPFP child from it.");
                    last_error = Some(e);
                }
            }
        }
        let Some((request, child)) = built else {
            // The last funding's error, such as the amount a child needs (D4 (f)).
            if let Some(e) = last_error {
                warn!(trade_id, what = next.what, error = %e, "No CPFP child is built.");
            }
            return ChildOutcome::NotBuilt;
        };
        let parent_txid = parent.compute_txid();
        let coins: Vec<OutPoint> = child
            .input
            .iter()
            .map(|i| i.previous_output)
            .filter(|o| o.txid != parent_txid)
            .collect();
        let replaced = child_for.replaces().map(|old| cpfp::Replaced {
            fee: old.fee,
            weight: old.tx.weight(),
        });
        next.entry.package_fee = cpfp::package_fee(&request, &child, replaced).ok();
        // Only a Redirect Tx has a reserve or a queued child to replace.
        next.what = match (request.funding, replaced) {
            (CpfpFunding::Reserve(_), None) => "Redirect Tx with a CPFP child from its reserve",
            (CpfpFunding::Reserve(_), Some(_)) => {
                "Redirect Tx with a new CPFP child from its reserve"
            }
            (_, None) => child_for.what(),
            (_, Some(_)) => "Redirect Tx with a new CPFP child",
        };
        next.entry.submission = Submission::Package { parent, child };
        // The entry first, as the obligation, then the locks. A lock that fails leaves its coin
        // selectable by another spend, which would only cost the child, until the first use of
        // the wallet after the next restart locks it again.
        if let Err(e) = self.engine.enqueue(&next.entry) {
            warn!(trade_id, error = %e, "The package is not queued; retrying.");
            next.entry.submission = Submission::Single(next.entry.submission.main_tx().clone());
            next.entry.package_fee = None;
            return ChildOutcome::NotBuilt;
        }
        for coin in coins {
            if let Err(e) = wallet.lock_utxo(coin) {
                warn!(trade_id, %coin, error = %e, "A coin of a CPFP child is not locked.");
            }
        }
        ChildOutcome::Queued
    }

    /// Our claim of our escrow: the presigned key-path Claim Tx while it pays the target, else
    /// the script-path claim at the target, its fee within the spend cap of the escrow (ADR-0001
    /// D1, ADR-0003 D4 (d)). A queued claim that pays less than the target, as the relay floor
    /// rose after it was sent, is replaced by a script-path claim at most once per bump
    /// interval; the claim has no deadline, so it never turns urgent. A degraded trade makes no
    /// new signature (ADR-0004 D3), so it sends the presigned one only.
    fn claim(&self, model: &TradeModel, facts: &Facts<'_>) -> ModelResult<Option<NextTx>> {
        let escrow = model.my_escrow()?;
        let spent = escrow.prevout.value;
        let queued = queued_spend_of(facts.queued, escrow.outpoint);
        let (presigned, presigned_rate) = model.my_claim_tx()?;
        let key_path = || NextTx::single(presigned.clone(), "Claim Tx (key path)");
        if facts.degraded {
            return Ok(queued.is_none().then(key_path));
        }
        let policy = fees::bump_policy(model.network());
        let paid = queued
            .map(|q| rate_of(q.submission.main_tx(), spent))
            .transpose()?;
        let target = fees::bump_target(
            policy,
            &BumpInput {
                presigned: presigned_rate,
                estimate: facts.estimate,
                relay_floor: facts.relay_floor,
                previous_target: paid,
                blocks_to_deadline: None,
                blocks_since_bump: 0,
            },
        );
        let tip = facts.status.tip_height;
        let Some((old, paid)) = queued.zip(paid) else {
            if presigned_rate >= target {
                return Ok(Some(key_path()));
            }
            return Ok(Some(
                match capped_script_path_claim(model, target, None, spent)? {
                    Some(claim) if rate_of(&claim, spent)? > presigned_rate => {
                        self.memory
                            .lock()
                            .claim_signed_at
                            .insert(model.trade_id().to_owned(), tip);
                        NextTx::single(claim, "Claim Tx (script path)")
                    }
                    // The cap leaves no better rate than the presigned one.
                    _ => key_path(),
                },
            ));
        };
        let since = {
            let mut memory = self.memory.lock();
            let at = memory
                .claim_signed_at
                .entry(model.trade_id().to_owned())
                .or_insert(tip);
            tip.saturating_sub(*at)
        };
        if !fees::should_bump(policy, paid, target, false, Some(since)) {
            return Ok(None);
        }
        let Some(claim) = capped_script_path_claim(model, target, Some(old), spent)? else {
            debug!(
                trade_id = model.trade_id(),
                "The claim cannot be replaced within its cap."
            );
            return Ok(None);
        };
        self.memory
            .lock()
            .claim_signed_at
            .insert(model.trade_id().to_owned(), tip);
        let mut next = NextTx::single(claim, "Claim Tx (script path), bumped");
        next.replaces = Some(old.txid());
        next.keep_replaced_until_taken = true;
        Ok(Some(next))
    }

    /// The wallet coins to unlock of CPFP children whose entry left the outbox, or whose entry
    /// has another child now (ADR-0003 D4): the child never confirmed, or it did and its coins
    /// are spent, so the lock is no longer needed either way. A coin stays due until its unlock
    /// succeeds, a busy wallet included.
    fn dropped_child_coins(&self) -> BTreeSet<OutPoint> {
        if self.trade_wallet.is_none() {
            return BTreeSet::new();
        }
        let current = self.queued_child_coins();
        let mut memory = self.memory.lock();
        let still: BTreeSet<OutPoint> = current.values().flatten().copied().collect();
        let dropped: Vec<OutPoint> = memory
            .child_coins
            .values()
            .flatten()
            .filter(|coin| !still.contains(coin))
            .copied()
            .collect();
        memory.unlock_due.extend(dropped);
        memory.child_coins = current;
        memory.unlock_due.clone()
    }

    /// Unlocks the coins `due` of [`Self::dropped_child_coins`], with the wallet held. Coins still
    /// in a queued child stay.
    fn release_dropped_child_coins(
        &self,
        due: &BTreeSet<OutPoint>,
        wallet: &mut (dyn ProtocolWalletApi + Send),
    ) {
        if due.is_empty() {
            return;
        }
        // Read again with the wallet held, as a step that queues a child holds it too: a coin
        // that a child queued meanwhile spends stays locked.
        let still: BTreeSet<OutPoint> = self.queued_child_coins().into_values().flatten().collect();
        let locked: BTreeSet<OutPoint> = wallet.list_locked_utxos().into_iter().collect();
        // A Redirect reserve keeps its lock while its trade holds it: the hold's release ends it.
        let held: BTreeSet<OutPoint> = wallet
            .reserved_utxos()
            .into_iter()
            .map(|(coin, _)| coin)
            .collect();
        let mut settled = BTreeSet::new();
        for coin in due {
            if still.contains(coin) || !locked.contains(coin) || held.contains(coin) {
                settled.insert(*coin);
                continue;
            }
            match wallet.unlock_utxo(*coin) {
                Ok(()) => {
                    info!(%coin, "Coin of a dropped CPFP child released.");
                    settled.insert(*coin);
                }
                Err(e) => {
                    warn!(%coin, error = %e, "A coin of a dropped CPFP child stays locked; retrying.");
                }
            }
        }
        self.memory
            .lock()
            .unlock_due
            .retain(|coin| !settled.contains(coin));
    }

    /// The coins of each queued CPFP child besides its parent's output, by the txid of its entry.
    fn queued_child_coins(&self) -> BTreeMap<Txid, BTreeSet<OutPoint>> {
        self.engine
            .tracked_ids()
            .iter()
            .flat_map(|id| self.engine.queued_for(id))
            .filter_map(|entry| match &entry.submission {
                Submission::Package { parent, child } => {
                    let parent_txid = parent.compute_txid();
                    let coins = child
                        .input
                        .iter()
                        .map(|i| i.previous_output)
                        .filter(|o| o.txid != parent_txid)
                        .collect();
                    Some((entry.txid(), coins))
                }
                _ => None,
            })
            .collect()
    }

    /// Whether the buyer's trade is still to close on a Swap Tx in a block. Checked with no wallet,
    /// so a closed trade or a seller's own sweep makes no wallet work, and no sync waits for the
    /// wallet for it.
    fn closes_on_swap(&self, trade_id: &str) -> bool {
        let (Some(_), Some(model)) = (
            &self.trade_wallet,
            self.trade_models.get_trade_model(trade_id),
        ) else {
            return false;
        };
        model.lock().map_or_else(
            |_| {
                warn!(trade_id, "Swap Tx seen, but the trade state is unusable.");
                false
            },
            |model| model.closes_on_swap_tx(),
        )
    }

    /// The buyer's side of a Swap Tx on chain (ADR-0001 D3 (c)), with the wallet held: the adaptor
    /// signature reveals the seller's key share for the buyer's payout, so the buyer closes
    /// `Forced` with the full key of its payout imported into the wallet.
    fn close_on_swap(
        &self,
        trade_id: &str,
        swap_tx: &Transaction,
        block: BlockHash,
        wallet: &mut (dyn ProtocolWalletApi + Send),
    ) {
        let Some(model) = self.trade_models.get_trade_model(trade_id) else {
            return;
        };
        let Ok(mut model) = model.lock() else {
            warn!(trade_id, "Swap Tx seen, but the trade state is unusable.");
            return;
        };
        // Read-only, and true for the Swap Tx whether or not its share was taken already.
        if !model.closes_on_swap_tx() || !model.reveals_sellers_share(swap_tx) {
            return;
        }
        // The key import writes the wallet's database, which blocks, as publishing does.
        let closed = task::block_in_place(|| model.close_on_swap_tx(swap_tx, block, wallet))
            .map_err(Status::from);
        match self.durable.finish(&mut model, closed) {
            Ok(()) => {
                info!(trade_id, "Swap Tx seen: trade closed, payout key imported.");
                // The close had the wallet forget our Custom Payout Tx already.
                self.memory
                    .lock()
                    .payout_forgotten
                    .insert(trade_id.to_owned());
            }
            Err(e) => warn!(trade_id, error = %e, "Swap Tx seen, but the close failed; retrying."),
        }
    }
}

type ModelResult<T> = Result<T, ProtocolErrorKind>;

/// The fee inputs of a sync, the same for every trade.
#[derive(Clone, Copy, Default)]
struct Market {
    relay_floor: Option<FeeRate>,
    estimate: Option<FeeRate>,
}

/// What [`ChainDriver::next_tx`] decides on, besides the model.
struct Facts<'a> {
    status: &'a TradeChainStatus,
    start_tip: u32,
    relay_floor: Option<FeeRate>,
    /// The fresh or else the last known fee estimate, if the daemon has a source.
    estimate: Option<FeeRate>,
    degraded: bool,
    /// The trade's queued outbox entries.
    queued: &'a [OutboxEntry],
}

/// A step of a trade that needs the wallet, which the sync takes in its wallet phase.
enum WalletWork {
    /// The buyer's close on the Swap Tx in `block`, which imports its payout key.
    CloseOnSwap {
        swap_tx: Arc<Transaction>,
        block: BlockHash,
    },
    /// The reclaim of a timed-out deposit, at the rate of the market the wallet phase reads.
    Reclaim { due: timeouts::DueReclaim },
    /// The end of the wallet's hold of a released Redirect reserve.
    ReleaseHold,
    /// The wallet's forgetting of our dead Custom Payout Tx, which `winner` beat.
    ForgetPayout {
        payout: Txid,
        winner: Arc<Transaction>,
    },
    /// The CPFP child of a due tx, which is sent with it or, without a wallet, as
    /// [`ChainDriver::after_child`] says.
    Child(Box<ChildWork>),
}

/// A tx whose CPFP child the wallet phase builds. Its parent is queued, unless it replaces a
/// queued package, and nothing of it is sent before the child step.
struct ChildWork {
    next: NextTx,
    child_for: ChildFor,
    /// The tip of the sync, the start of a Redirect Tx child's bump interval.
    tip: u32,
    /// Whether the parent was not queued before this sync, so that nothing sent it yet.
    fresh: bool,
}

/// What became of a CPFP child.
#[derive(Clone, Copy, Debug)]
enum ChildOutcome {
    /// Built, and the package queued.
    Queued,
    /// None built: no funding builds one, or the package is not queued, or the daemon has no
    /// trade wallet.
    NotBuilt,
    /// None tried: the wait for the wallet ran out, or the wallet's lock failed.
    NoWallet,
}

/// A tx of the wallet phase, sent once the wallet is free again.
enum Outgoing {
    Tx(String, Box<NextTx>),
    Reclaim(String, timeouts::BuiltReclaim),
}

/// A tx to send, and the queued entry it replaces.
struct NextTx {
    entry: OutboxEntry,
    replaces: Option<Txid>,
    /// The replaced entry stays queued until the backend took the new tx, which otherwise is
    /// forgotten.
    keep_replaced_until_taken: bool,
    /// The CPFP child to build from wallet coins before it is sent.
    child: Option<ChildFor>,
    what: &'static str,
}

/// The trade's held Redirect reserve, the first funding of its Redirect child. A reserve that
/// cannot be read is an optional funding that fails: the Redirect Tx still goes, with a child
/// from wallet coins or alone.
fn held_reserve(model: &TradeModel) -> Option<OutPoint> {
    if !model.redirect_reserve_held() {
        return None;
    }
    model
        .redirect_reserve()
        .inspect_err(|e| {
            warn!(trade_id = model.trade_id(), error = %e,
                "The Redirect reserve is not found in the deposit; wallet coins fund the child.");
        })
        .ok()
        .flatten()
        .map(|reserve| reserve.outpoint)
}

/// What a CPFP child is built for (`CpfpRequest` without the parent and the funding).
struct ChildFor {
    own_vout: u32,
    parent_fee: Amount,
    target: FeeRate,
    max_package_fee: Amount,
    parent: ChildParent,
}

/// The tx a CPFP child bumps, with what only a Redirect Tx child has.
enum ChildParent {
    Redirect {
        /// The trade's held Redirect reserve, the first funding to try.
        reserve: Option<ReserveFunding>,
        /// The child of the queued package that this one replaces.
        replaces: Option<QueuedChild>,
    },
    /// The seller's Swap Tx, whose child takes wallet coins only.
    Swap,
}

/// A held Redirect reserve and the rates it funds a child at besides the target.
struct ReserveFunding {
    outpoint: OutPoint,
    /// The rate the reserve is sized for (ADR-0003 D4 (e)), which it funds when the target is
    /// past it.
    rate: FeeRate,
    /// The rate the reserve funds when the spend cap keeps it below the reserve rate.
    relay_floor: Option<FeeRate>,
}

impl ChildFor {
    const fn reserve(&self) -> Option<&ReserveFunding> {
        match &self.parent {
            ChildParent::Redirect { reserve, .. } => reserve.as_ref(),
            ChildParent::Swap => None,
        }
    }

    const fn replaces(&self) -> Option<&QueuedChild> {
        match &self.parent {
            ChildParent::Redirect { replaces, .. } => replaces.as_ref(),
            ChildParent::Swap => None,
        }
    }

    /// What the package is, for the log.
    const fn what(&self) -> &'static str {
        match self.parent {
            ChildParent::Redirect { .. } => "Redirect Tx with a CPFP child",
            ChildParent::Swap => "Swap Tx with a CPFP child",
        }
    }
}

/// A queued CPFP child and its own fee, against which its replacement is priced.
struct QueuedChild {
    tx: Transaction,
    fee: Amount,
}

impl NextTx {
    const fn single(tx: Transaction, what: &'static str) -> Self {
        Self {
            entry: OutboxEntry {
                trade_id: String::new(),
                submission: Submission::Single(tx),
                parent_fee_rate: None,
                package_fee: None,
            },
            replaces: None,
            keep_replaced_until_taken: false,
            child: None,
            what,
        }
    }
}

const fn other(party: Party) -> Party {
    match party {
        Party::Buyer => Party::Seller,
        Party::Seller => Party::Buyer,
    }
}

/// Whether the trade's state rests on a confirmed spend of this class.
const fn moves_state(class: SpendClass) -> bool {
    matches!(
        class,
        SpendClass::Warning(_)
            | SpendClass::CustomPayout
            | SpendClass::Redirect(_)
            | SpendClass::Claim(_)
            | SpendClass::Penalty(_)
            | SpendClass::Swap
    )
}

/// Whether INV-0003-11 lets a trader's Redirect reserve go (ADR-0003 D4 (e)): we hold the full
/// key of the escrow the peer's Warning Tx would create (our answer is the Penalty Tx), at once,
/// as the key is durable state and not a chain event; or, each at [`FINAL_DEPTH`], our Warning
/// Tx or a spend that ends every Warning obligation spends BP or SP, the peer's Warning escrow is
/// spent, or a deposit input is spent by another tx than the deposit. A confirmed peer Warning Tx
/// alone never does: its escrow still needs our Redirect Tx. Nor does a spend of BP or SP that
/// fits no class: it may be the peer's Warning Tx that the trade does not know, so it fails
/// closed and the reserve stays held.
///
/// A signed deposit that never confirms ends by the last arm: the reclaim of the deposit timeout
/// (ADR-0005 D7) spends our deposit inputs, and the peer may spend one of its own, so once such
/// a spend is final the deposit can never confirm and its reserve output never exists. For our
/// reclaim that is when `depositTimeout` reads RECLAIMED; a final spend of a peer input ends the
/// hold while it may still read RECLAIMING. Before the spend is final the hold stays, as the
/// Deposit Tx may still win and need the reserve. With no spend of a deposit input there is no
/// end, as the Deposit Tx can still confirm: a trader that moved the trade on by its own step
/// sends no reclaim, nor does a record without a deposit clock (a gate item of `server.rs`).
fn reserve_release_due(holds_peers_escrow_key: bool, me: Party, status: &TradeChainStatus) -> bool {
    holds_peers_escrow_key
        || status
            .spends
            .iter()
            .filter(|s| s.confirmations >= FINAL_DEPTH)
            .any(|s| match s.watched {
                WatchedOutput::BuyerPayout | WatchedOutput::SellerPayout => {
                    s.class == SpendClass::Warning(me) || s.class.ends_warning_obligations()
                }
                WatchedOutput::Escrow(party) => party == other(me),
                WatchedOutput::DepositInput => s.class == SpendClass::DepositConflicted,
            })
}

/// Our signed Custom Payout Tx with the tx that beat it, once another tx that spends BP or SP is
/// in a block: the payout can no longer confirm, and a wallet that recorded it at its broadcast
/// would count it pending for good, as no compact block filter sync reports a tx evicted
/// (ADR-0006 A4). A payout that confirms after a reorg is canonical again from its block.
fn dead_custom_payout(
    model: &TradeModel,
    status: &TradeChainStatus,
) -> Option<(Txid, Arc<Transaction>)> {
    let payout = model.custom_payout()?.0.compute_txid();
    status
        .spends
        .iter()
        .find(|s| {
            matches!(
                s.watched,
                WatchedOutput::BuyerPayout | WatchedOutput::SellerPayout
            ) && s.confirmations >= TRIGGER_DEPTH
                && s.txid != payout
        })
        .map(|s| (payout, Arc::clone(&s.tx)))
}

/// `CustomPayoutStatus.sendState`, empty without a signed payout. `BEATEN` once another
/// spend of BP or SP is in a block, so the payout can never confirm; `REFUSED` while the node
/// refused its last submission, which is resubmitted; `SENT` once the chain shows it, or a node
/// or peer took its last submission, or the trade closed on it (a custom close follows a send
/// that reached the network, ADR-0006 A3); `SIGNED` while only our signature exists; `QUEUED`
/// for a finalized payout otherwise, which the engine resubmits at every block, or without an
/// engine the next `CustomCloseTrade` sends. The outcome of this run's last submission comes
/// first; without one, the outcome the trade record kept, so a restart reads as before
/// it.
pub(crate) fn custom_payout_send_state(
    model: &TradeModel,
    status: Option<&TradeChainStatus>,
    engine: Option<&ChainEngine>,
) -> &'static str {
    let Some((tx, _, finalized)) = model.custom_payout() else {
        return "";
    };
    let txid = tx.compute_txid();
    if let Some(status) = status {
        if dead_custom_payout(model, status).is_some() {
            return "BEATEN";
        }
        if status.spends.iter().any(|s| s.txid == txid) {
            return "SENT";
        }
    }
    if !finalized {
        return "SIGNED";
    }
    let fresh = engine
        .and_then(|e| e.last_send(txid))
        .filter(|outcome| *outcome != SendOutcome::Unknown);
    match fresh.or_else(|| model.custom_payout_last_send()) {
        Some(SendOutcome::Refused) => "REFUSED",
        Some(SendOutcome::Sent) => "SENT",
        _ if model.state() == TradeState::TradeClosed(ClosureType::Custom) => "SENT",
        _ => "QUEUED",
    }
}

/// Whether a deposit payout is spent, in a block or not.
fn payout_spent(status: &TradeChainStatus) -> bool {
    status.spends.iter().any(|s| {
        matches!(
            s.watched,
            WatchedOutput::BuyerPayout | WatchedOutput::SellerPayout
        )
    })
}

/// Whether a sync may send a tx whose fee needs the relay floor: a Warning Tx is confirmed.
fn needs_relay_floor(status: &TradeChainStatus) -> bool {
    status
        .spends
        .iter()
        .any(|s| matches!(s.class, SpendClass::Warning(_)) && s.confirmations >= TRIGGER_DEPTH)
}

/// The queued entry whose tx spends `outpoint` and pays the most fee: after a P2P relay a
/// replaced spend stays queued beside its replacement, and a bump compares with the newest. Every
/// spend of an escrow has it as its one input, so the most fee is the least paid out.
fn queued_spend_of(queued: &[OutboxEntry], outpoint: OutPoint) -> Option<&OutboxEntry> {
    queued
        .iter()
        .filter(|e| spends(e, outpoint))
        .min_by_key(|e| {
            e.submission
                .main_tx()
                .output
                .iter()
                .map(|o| o.value)
                .sum::<Amount>()
        })
}

/// Whether the main tx of `entry` spends `outpoint`.
fn spends(entry: &OutboxEntry, outpoint: OutPoint) -> bool {
    entry
        .submission
        .main_tx()
        .input
        .iter()
        .any(|i| i.previous_output == outpoint)
}

/// The signed weight of the Penalty Tx, which has one key-path input and one output.
const PENALTY_WEIGHT: Weight = protocol::transaction::SIGNED_FORWARDING_TX_WEIGHT;

/// The rate of a node's increment for a replacement: Bitcoin Core's `-incrementalrelayfee`
/// default of 1 sat/vB, an upper bound of the lower defaults of later versions.
const INCREMENTAL_RELAY_FEE: FeeRate = FeeRate::from_sat_per_kwu(250);

/// The lowest rate at which a tx of `weight` replaces the queued entry `old`, whose main tx spends
/// `spent` (BIP 125 rules 3, 4 and 6): a fee of at least the old fee, of a package its parent's
/// and child's together, plus the increment on the new size, and a higher rate than the old main
/// tx's own. `None` for a package queued without its fee.
fn replacement_rate(
    old: &OutboxEntry,
    spent: Amount,
    weight: Weight,
) -> ModelResult<Option<FeeRate>> {
    let old_tx = old.submission.main_tx();
    let paid = old_tx.output.iter().map(|o| o.value).sum();
    let parent_fee = spent
        .checked_sub(paid)
        .ok_or(ProtocolErrorKind::MalformedPreparedTx("queued tx fee"))?
        .to_sat();
    // A package is replaced with its child, whose fee the replacement pays too (rule 3); the
    // rate it beats is the parent's own, the one tx it conflicts with directly.
    let old_fee = match (&old.submission, old.package_fee) {
        (Submission::Single(_), _) => parent_fee,
        (Submission::Package { .. }, Some(package_fee)) => package_fee.to_sat().max(parent_fee),
        _ => return Ok(None),
    };
    let increment = INCREMENTAL_RELAY_FEE
        .to_sat_per_kwu()
        .saturating_mul(weight.to_vbytes_ceil() * 4)
        .div_ceil(1000);
    // Rounded up, so that the fee at the rate is at least the old fee plus the increment.
    let by_fee = old_fee
        .saturating_add(increment)
        .saturating_mul(1000)
        .div_ceil(weight.to_wu().max(1));
    let by_rate = parent_fee.saturating_mul(1000) / old_tx.weight().to_wu().max(1) + 1;
    Ok(Some(FeeRate::from_sat_per_kwu(by_fee.max(by_rate))))
}

/// The script-path claim at `rate`, at least at the rate that replaces the queued claim
/// `replaces`, with its fee within the spend cap of the escrow that it spends, `spent` (ADR-0003
/// D4 (d)): a relay floor, which one peer of a compact block filter node may raise, never takes
/// more. Above the cap it is signed at the cap rate, and `None` if that rate is below the floor
/// or does not replace `replaces`.
fn capped_script_path_claim(
    model: &TradeModel,
    rate: FeeRate,
    replaces: Option<&OutboxEntry>,
    spent: Amount,
) -> ModelResult<Option<Transaction>> {
    let weight = model.script_path_claim_weight()?;
    let cap_rate = fees::bump_spend_cap(spent) / weight;
    let needed = match replaces {
        Some(old) => replacement_rate(old, spent, weight)?,
        None => None,
    };
    let rate = rate.max(needed.unwrap_or(FeeRate::ZERO));
    let rate = if rate <= cap_rate {
        rate
    } else if cap_rate < fees::FEE_RATE_FLOOR || needed.is_some_and(|needed| needed > cap_rate) {
        return Ok(None);
    } else {
        cap_rate
    };
    Ok(Some(model.sign_script_path_claim(rate)?))
}

/// The rate a node sees for a package that pays `fee`: on the vbytes of each tx, rounded up, as a
/// node counts them.
fn package_rate(fee: Amount, parent: &Transaction, child: &Transaction) -> FeeRate {
    let vsize = u64::try_from(parent.vsize().saturating_add(child.vsize())).unwrap_or(u64::MAX);
    fee / Weight::from_vb(vsize)
        .unwrap_or(Weight::MAX)
        .max(Weight::from_wu(1))
}

/// The rate of a one-input tx that spends `spent`.
fn rate_of(tx: &Transaction, spent: Amount) -> ModelResult<FeeRate> {
    let paid = tx.output.iter().map(|o| o.value).sum();
    let fee = spent
        .checked_sub(paid)
        .ok_or(ProtocolErrorKind::MalformedPreparedTx("queued tx fee"))?;
    Ok(fee / tx.weight())
}

/// The spend of SP for an open buyer's trade to close on: the Swap Tx, once it has
/// [`TRIGGER_DEPTH`] confirmations. A Swap Tx whose share the buyer already took, in a close
/// that then failed, is classified as the seller's sweep (ADR-0005 D2: the buyer holds `p_s`), so
/// that class is a candidate as well; `close_on_swap` acts only on a tx that reveals the share.
fn swap_to_close_on(status: &TradeChainStatus) -> Option<&SpendStatus> {
    status.spends.iter().find(|spend| {
        spend.confirmations >= TRIGGER_DEPTH
            && (spend.class == SpendClass::Swap
                || (spend.class == SpendClass::PayoutSweep(Party::Seller)
                    && spend.watched == WatchedOutput::SellerPayout))
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bdk_wallet::bitcoin::absolute::LockTime;
    use bdk_wallet::bitcoin::hashes::Hash as _;
    use bdk_wallet::bitcoin::transaction::Version;
    use bdk_wallet::bitcoin::{Transaction, Txid};

    use super::*;
    use crate::chain_engine::TxChainStatus;

    fn spend(watched: WatchedOutput, class: SpendClass, confirmations: u32) -> SpendStatus {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![],
        };
        SpendStatus {
            watched,
            class,
            txid: tx.compute_txid(),
            tx: Arc::new(tx),
            confirmations,
            block: BlockRef {
                height: 0,
                hash: BlockHash::all_zeros(),
            },
        }
    }

    fn status(spends: Vec<SpendStatus>) -> TradeChainStatus {
        TradeChainStatus {
            revision: 0,
            tip_height: 0,
            deposit: TxChainStatus {
                txid: Txid::all_zeros(),
                confirmations: 0,
                block_height: None,
            },
            spends,
            alerts: vec![],
        }
    }

    #[test]
    fn the_queued_spend_of_an_escrow_is_the_one_that_pays_most() {
        // A claim bumped over P2P keeps both entries queued: the bump compares with the newer.
        let escrow = OutPoint::new(Txid::all_zeros(), 0);
        let entry = |paid: u64| OutboxEntry {
            trade_id: String::new(),
            submission: Submission::Single(Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![bdk_wallet::bitcoin::TxIn {
                    previous_output: escrow,
                    ..Default::default()
                }],
                output: vec![bdk_wallet::bitcoin::TxOut {
                    value: Amount::from_sat(paid),
                    script_pubkey: bdk_wallet::bitcoin::ScriptBuf::new(),
                }],
            }),
            parent_fee_rate: None,
            package_fee: None,
        };
        let (old, new) = (entry(9_000), entry(8_000));
        for queued in [[old.clone(), new.clone()], [new.clone(), old.clone()]] {
            assert_eq!(queued_spend_of(&queued, escrow), Some(&new));
        }
        assert_eq!(
            queued_spend_of(&[old], OutPoint::new(Txid::all_zeros(), 1)),
            None
        );
    }

    #[test]
    fn the_redirect_reserve_goes_at_every_terminal_state_and_never_on_a_peer_warning_alone() {
        // ADR-0003 D4 (e), INV-0003-11, for each trader.
        use SpendClass as C;
        use WatchedOutput::{BuyerPayout, DepositInput, Escrow, SellerPayout};
        for me in [Party::Buyer, Party::Seller] {
            let peer = other(me);
            let due =
                |key: bool, spends: Vec<SpendStatus>| reserve_release_due(key, me, &status(spends));
            let warning_of = |poster, c| {
                vec![
                    spend(BuyerPayout, C::Warning(poster), c),
                    spend(SellerPayout, C::Warning(poster), c),
                ]
            };
            let with_warning = |poster, answer: SpendStatus| {
                let mut spends = warning_of(poster, FINAL_DEPTH + 10);
                spends.push(answer);
                spends
            };
            // A cooperative close, or a Penalty Tx as the answer: the peer's escrow key is ours.
            assert!(due(true, vec![]), "{me:?}");
            assert!(due(true, warning_of(peer, FINAL_DEPTH + 10)), "{me:?}");
            for (terminal, spends) in [
                ("Swap Tx", vec![spend(SellerPayout, C::Swap, FINAL_DEPTH)]),
                (
                    "Custom Payout Tx",
                    vec![
                        spend(BuyerPayout, C::CustomPayout, FINAL_DEPTH),
                        spend(SellerPayout, C::CustomPayout, FINAL_DEPTH),
                    ],
                ),
                ("our Warning Tx", warning_of(me, FINAL_DEPTH)),
                (
                    "a payout sweep",
                    vec![spend(
                        SellerPayout,
                        C::PayoutSweep(Party::Seller),
                        FINAL_DEPTH,
                    )],
                ),
                (
                    "our Claim Tx",
                    with_warning(me, spend(Escrow(me), C::Claim(me), FINAL_DEPTH)),
                ),
                (
                    "the peer's Penalty Tx",
                    with_warning(me, spend(Escrow(me), C::Penalty(peer), FINAL_DEPTH)),
                ),
                (
                    "our Redirect Tx",
                    with_warning(peer, spend(Escrow(peer), C::Redirect(me), FINAL_DEPTH)),
                ),
                (
                    "our Penalty Tx",
                    with_warning(peer, spend(Escrow(peer), C::Penalty(me), FINAL_DEPTH)),
                ),
                (
                    "the peer's Claim Tx",
                    with_warning(peer, spend(Escrow(peer), C::Claim(peer), FINAL_DEPTH)),
                ),
                (
                    "a conflicted deposit",
                    vec![spend(DepositInput, C::DepositConflicted, FINAL_DEPTH)],
                ),
            ] {
                assert!(due(false, spends.clone()), "{me:?}: {terminal}");
                let shallow: Vec<SpendStatus> = spends
                    .into_iter()
                    .map(|mut s| {
                        s.confirmations = s.confirmations.min(FINAL_DEPTH - 1);
                        s
                    })
                    .collect();
                assert!(!due(false, shallow), "{me:?}: {terminal} not final yet");
            }
            // The peer's Warning Tx alone, however deep, and its escrow spent but not final.
            assert!(!due(false, warning_of(peer, 1_000)), "{me:?}");
            assert!(
                !due(
                    false,
                    with_warning(peer, spend(Escrow(peer), C::Redirect(me), FINAL_DEPTH - 1))
                ),
                "{me:?}"
            );
            // The deposit itself, nothing, and a spend of our own escrow without our Warning Tx,
            // which a valid chain does not have.
            assert!(
                !due(false, vec![spend(DepositInput, C::Deposit, 100)]),
                "{me:?}"
            );
            assert!(!due(false, vec![]), "{me:?}");
            assert!(
                !due(false, vec![spend(Escrow(me), C::Claim(me), FINAL_DEPTH)]),
                "{me:?}"
            );
            // A spend of BP or SP that fits no class, however deep: it may be the peer's Warning
            // Tx.
            assert!(
                !due(
                    false,
                    vec![
                        spend(BuyerPayout, C::UnknownSpend, 1_000),
                        spend(SellerPayout, C::UnknownSpend, 1_000),
                    ]
                ),
                "{me:?}"
            );
        }
    }

    #[test]
    fn a_swap_is_closed_on_again_after_its_share_was_taken() {
        use WatchedOutput::{BuyerPayout, SellerPayout};
        let candidate = |s| swap_to_close_on(&status(vec![s])).is_some();
        assert!(candidate(spend(SellerPayout, SpendClass::Swap, 1)));
        // A close that failed after extracting the share: the same tx is now the seller's
        // sweep, and the retry must still find it.
        assert!(candidate(spend(
            SellerPayout,
            SpendClass::PayoutSweep(Party::Seller),
            1
        )));
        assert!(
            !candidate(spend(SellerPayout, SpendClass::Swap, 0)),
            "in no block yet"
        );
        assert!(!candidate(spend(SellerPayout, SpendClass::UnknownSpend, 3)));
        assert!(!candidate(spend(
            BuyerPayout,
            SpendClass::PayoutSweep(Party::Buyer),
            3
        )));
        assert!(!candidate(spend(
            BuyerPayout,
            SpendClass::Warning(Party::Seller),
            3
        )));
    }
}
